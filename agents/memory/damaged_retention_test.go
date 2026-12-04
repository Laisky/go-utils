package memory

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	storageengine "github.com/Laisky/go-utils/v7/agents/memory/storage"
)

// retentionConfig uses a clock that a test can change, and an archive format that
// all storage supports.
func retentionConfig(now *time.Time) Config {
	conf := recoveryConfig()
	conf.TimeNow = func() time.Time { return *now }
	conf.ArchiveFormat = ArchiveFormatZstdBase64V1
	return conf
}

// TestSweepDeletesDamagedRecordsOnSchedule deletes records without a readable expiry
// time when the last normal record of the same file would expire, and not earlier.
func TestSweepDeletesDamagedRecordsOnSchedule(t *testing.T) {
	const (
		expired    = `{"id":"old","expires_at":"2000-01-01T00:00:00Z"}` + "\n"
		active     = `{"id":"new","expires_at":"2999-01-01T00:00:00Z"}` + "\n"
		permanent  = `{"id":"permanent"}` + "\n"
		badExpiry  = `{"id":"unknown","expires_at":7}` + "\n"
		damaged    = tornRecord + "\n" + badExpiry
		customName = "/memory/" + recoverySession + "/memory_tiers/L1/notes.jsonl"
	)
	// The clock starts on Tuesday, November 10, 2026. Its week ends on November 15.
	nextDay := time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)
	weekly := time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)
	later := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	daily := tierFactsShardPath(recoverySession, memoryTierL1, recoveryTime)
	for name, test := range map[string]struct {
		path, before   string
		l1Days         int
		due            time.Time
		kept, finished string
	}{
		"daily file":             {daily, expired + damaged, 0, nextDay, damaged, ""},
		"weekly file":            {tierFactsShardPath(recoverySession, memoryTierL2, recoveryTime), expired + damaged, 0, weekly, damaged, ""},
		"only damaged":           {daily, damaged, 0, nextDay, damaged, ""},
		"longer retention":       {daily, damaged, 5, time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC), damaged, ""},
		"with an active fact":    {daily, damaged + active, 0, later, damaged + active, damaged + active},
		"with a permanent fact":  {daily, damaged + permanent, 0, nextDay, damaged + permanent, permanent},
		"file of unknown period": {customName, damaged, 0, later, damaged, damaged},
	} {
		t.Run(name, func(t *testing.T) {
			onDefaultBackends(t, func(t *testing.T, backend storageengine.Engine) {
				now := recoveryTime
				conf := retentionConfig(&now)
				conf.L1RetentionDays = test.l1Days
				engine, err := NewEngine(backend, conf)
				require.NoError(t, err)
				saveTurns(t, engine, "one")
				require.NoError(t, backend.Write(
					t.Context(), recoveryProject, test.path, test.before, storageengine.WriteModeTruncate, 0))
				requireContent := func(expected string) {
					t.Helper()
					require.NoError(t, engine.RunMaintenance(t.Context(), recoveryProject, recoverySession))
					body, exists, err := engine.readJSONL(t.Context(), recoveryProject, test.path)
					require.NoError(t, err)
					require.Equal(t, expected, body)
					require.Equal(t, expected != "", exists)
				}
				requireContent(test.kept)
				now = test.due.Add(-time.Second)
				requireContent(test.kept)
				now = test.due
				requireContent(test.finished)
			})
		})
	}
}

// TestExpiredDamagedRecordDoesNotReachModel covers search, which reads stored files
// as text and can therefore also find damaged records.
func TestExpiredDamagedRecordDoesNotReachModel(t *testing.T) {
	now := recoveryTime
	backend := newDefaultLocal(t, t.TempDir())
	engine, err := NewEngine(backend, retentionConfig(&now))
	require.NoError(t, err)
	saveTurns(t, engine, "one")
	require.NoError(t, backend.Write(t.Context(), recoveryProject,
		tierFactsShardPath(recoverySession, memoryTierL1, now),
		`{"key":"health","value":"Is allergic to penic`, storageengine.WriteModeTruncate, 0))
	recalled := func() string {
		question := recoveryInput("query").InputItems
		question[0].Content[0].Text = "allergic"
		out, err := engine.BeforeTurn(t.Context(), BeforeTurnInput{
			Project: recoveryProject, SessionID: recoverySession, TurnID: "query", CurrentInput: question,
		})
		require.NoError(t, err)
		encoded, err := json.Marshal(out.InputItems)
		require.NoError(t, err)
		return string(encoded)
	}
	require.NoError(t, engine.RunMaintenance(t.Context(), recoveryProject, recoverySession))
	require.Contains(t, recalled(), "allergic to penic", "the record must be found before it is due")
	now = now.AddDate(0, 0, 1)
	require.NoError(t, engine.RunMaintenance(t.Context(), recoveryProject, recoverySession))
	require.NotContains(t, recalled(), "allergic to penic")
}

// TestTierShardLastDay compares the last day of a shard with the paths that the
// engine uses for every day, including years with 53 weeks, and rejects other files.
func TestTierShardLastDay(t *testing.T) {
	end := time.Date(2033, 1, 10, 0, 0, 0, 0, time.UTC)
	for day := time.Date(2019, 12, 20, 0, 0, 0, 0, time.UTC); day.Before(end); day = day.AddDate(0, 0, 1) {
		for _, tier := range []string{memoryTierL1, memoryTierL2} {
			shard := tierFactsShardPath("s", tier, day)
			last, ok := tierShardLastDay("s", tier, shard)
			require.True(t, ok, shard)
			require.False(t, last.Before(day), shard)
			require.Equal(t, shard, tierFactsShardPath("s", tier, last))
			require.NotEqual(t, shard, tierFactsShardPath("s", tier, last.AddDate(0, 0, 1)), shard)
		}
	}

	root := "/memory/s/memory_tiers/"
	for _, test := range [][2]string{
		{memoryTierL0, root + "L0/2026/11/facts-202611.jsonl"},
		{memoryTierL1, root + "L1/2026/11/facts-20261131.jsonl"},
		{memoryTierL1, root + "L1/2026/11/copy-20261110.jsonl"},
		{memoryTierL1, root + "L1/2026/12/facts-20261110.jsonl"},
		{memoryTierL1, "/memory/other/memory_tiers/L1/2026/11/facts-20261110.jsonl"},
		{memoryTierL2, root + "L2/2025/53/facts-2025-W53.jsonl"},
		{memoryTierL2, root + "L2/2026/00/facts-2026-W00.jsonl"},
		{memoryTierL2, root + "L2/2026/46/facts-2026-W46-copy.jsonl"},
		{memoryTierL2, root + "L2/2026/46/facts-2026-W999999999.jsonl"},
	} {
		_, ok := tierShardLastDay("s", test[0], test[1])
		require.False(t, ok, test[1])
	}
}
