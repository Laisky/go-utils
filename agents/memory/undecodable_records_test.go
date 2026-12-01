package memory

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v6/agents/internal/fileiotest"
	storageengine "github.com/Laisky/go-utils/v6/agents/memory/storage"
	"github.com/Laisky/go-utils/v6/agents/memory/storage/local"
)

// tornRecord is the start of a record whose write was interrupted.
const tornRecord = `{"id":"torn","value":"still recoverable by hand`

// onDefaultBackends runs a test on the ordinary local and MCP storage.
func onDefaultBackends(t *testing.T, run func(t *testing.T, backend storageengine.Engine)) {
	t.Helper()
	t.Run("local", func(t *testing.T) { run(t, newDefaultLocal(t, t.TempDir())) })
	t.Run("mcp", func(t *testing.T) { run(t, newDefaultMCP(t, fileiotest.New())) })
}

// saveTurns saves turns through the public engine.
func saveTurns(t *testing.T, engine *StandardEngine, turns ...string) {
	t.Helper()
	for _, turn := range turns {
		require.NoError(t, engine.AfterTurn(t.Context(), recoveryInput(turn)))
	}
}

// TestSweepKeepsUndecodableRecords removes expired facts and nothing else. A fact is
// expired if its expiry time can be read, even if the rest cannot be decoded. Other
// records that cannot be decoded, and fields of other versions, keep their bytes.
func TestSweepKeepsUndecodableRecords(t *testing.T) {
	const (
		expired = `{"id":"old","expires_at":"2000-01-01T00:00:00Z"}`
		active  = `{"id":"new", "expires_at":"2999-01-01T00:00:00Z","added_later":{"a":"<&>"}}`

		// These cannot be decoded as a fact.
		expiredWrongType = `{"id":7,"expires_at":"2000-01-01T00:00:00Z"}`
		activeWrongType  = `{"id":7,"expires_at":"2999-01-01T00:00:00Z"}`
		noExpiry         = `{"id":"unknown","expires_at":7}`
	)
	for name, test := range map[string]struct {
		before, after string
	}{
		"with active facts": {
			expired + "\n" + tornRecord + "\n\n" + active + "\r\n" + activeWrongType + "\n" + noExpiry + "\n" + expired + "\n",
			tornRecord + "\n" + active + "\r\n" + activeWrongType + "\n" + noExpiry + "\n",
		},
		"expired with wrong type": {
			active + "\n" + expiredWrongType + "\n" + tornRecord + "\n", active + "\n" + tornRecord + "\n",
		},
		"only expired with wrong type": {expiredWrongType + "\n", ""},
		"without active facts":         {tornRecord + "\n" + expired + "\n", tornRecord + "\n"},
		"incomplete last line":         {expired + "\n" + active + "\n" + tornRecord, active + "\n" + tornRecord + "\n"},
		"nothing has expired":          {active + "\n\n" + tornRecord, active + "\n\n" + tornRecord},
		"everything expired":           {expired + "\n" + expired, ""},
	} {
		t.Run(name, func(t *testing.T) {
			onDefaultBackends(t, func(t *testing.T, backend storageengine.Engine) {
				ctx := t.Context()
				engine, err := NewEngine(backend, recoveryConfig())
				require.NoError(t, err)
				saveTurns(t, engine, "one")
				shard := tierFactsShardPath(recoverySession, memoryTierL1, recoveryTime)
				require.NoError(t, backend.Write(ctx, recoveryProject, shard, test.before, storageengine.WriteModeTruncate, 0))
				for range 2 {
					require.NoError(t, engine.RunMaintenance(ctx, recoveryProject, recoverySession))
					info, err := backend.Stat(ctx, recoveryProject, shard)
					require.NoError(t, err)
					require.Equal(t, test.after != "", info.Exists)
					if info.Exists {
						body, err := backend.Read(ctx, recoveryProject, shard, 0, -1)
						require.NoError(t, err)
						require.Equal(t, test.after, body)
					}
				}
				if test.before == test.after {
					return // The sweep did not write the file, so its last line stays as it was.
				}
				added := MemoryFact{ID: "added", FactID: "added"}
				require.NoError(t, engine.appendJSONL(ctx, recoveryProject, shard, []MemoryFact{added}))
				facts, err := engine.loadFactsFromFile(ctx, recoveryProject, shard)
				require.NoError(t, err)
				require.Contains(t, facts, added, "an incomplete line must not damage the next record")
			})
		})
	}
}

// TestCompactionKeepsUndecodableRecords compacts through maintenance and through
// BeforeTurn. Each record that cannot be decoded is kept exactly once.
func TestCompactionKeepsUndecodableRecords(t *testing.T) {
	onDefaultBackends(t, func(t *testing.T, backend storageengine.Engine) {
		ctx := t.Context()
		conf := recoveryConfig()
		conf.RecentContextItems = 1
		engine, err := NewEngine(backend, conf)
		require.NoError(t, err)
		current := runtimeContextPath(recoverySession)
		requireCompacted := func(summary string) {
			t.Helper()
			body, err := backend.Read(ctx, recoveryProject, current, 0, -1)
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(body, tornRecord+"\n"), body)
			require.Equal(t, 1, strings.Count(body, tornRecord))
			require.Contains(t, body, summary)
			events, err := engine.loadContextEvents(ctx, recoveryProject, current)
			require.NoError(t, err)
			require.Len(t, events, 2, "the summary and the most recent event")
		}

		saveTurns(t, engine, "one")
		require.NoError(t, backend.Write(
			ctx, recoveryProject, current, tornRecord+"\n", storageengine.WriteModeAppend, 0))
		saveTurns(t, engine, "two", "three")
		require.NoError(t, engine.RunMaintenance(ctx, recoveryProject, recoverySession))
		requireCompacted("compacted 2 context events")

		saveTurns(t, engine, "four", "five")
		_, err = engine.BeforeTurn(ctx, BeforeTurnInput{
			Project: recoveryProject, SessionID: recoverySession, TurnID: "query",
			CurrentInput: recoveryInput("query").InputItems, MaxInputTok: 1,
		})
		require.NoError(t, err)
		requireCompacted("compacted 3 context events")
	})
}

// TestCompactionFromLegacyContextKeepsUndecodableRecords compacts the events of the
// legacy file, which are used if no event in the current file can be decoded. The
// result replaces the current file, and must keep its records.
func TestCompactionFromLegacyContextKeepsUndecodableRecords(t *testing.T) {
	onDefaultBackends(t, func(t *testing.T, backend storageengine.Engine) {
		ctx := t.Context()
		conf := recoveryConfig()
		conf.RecentContextItems = 1
		engine, err := NewEngine(backend, conf)
		require.NoError(t, err)
		saveTurns(t, engine, "one", "two", "three")
		current := runtimeContextPath(recoverySession)
		require.NoError(t, backend.Write(
			ctx, recoveryProject, current, tornRecord, storageengine.WriteModeTruncate, 0))
		require.NoError(t, engine.RunMaintenance(ctx, recoveryProject, recoverySession))
		body, err := backend.Read(ctx, recoveryProject, current, 0, -1)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(body, tornRecord+"\n"), body)
		events, err := engine.loadContextEvents(ctx, recoveryProject, current)
		require.NoError(t, err)
		require.Len(t, events, 2)
	})
}

// unreadableStorage has no transactions, and cannot read one file.
type unreadableStorage struct {
	storageengine.Engine
	path string
}

// Read fails for the selected file.
func (storage unreadableStorage) Read(
	ctx context.Context, project, path string, offset, length int64,
) (string, error) {
	if path == storage.path {
		return "", errBackendFault
	}
	return storage.Engine.Read(ctx, project, path, offset, length)
}

// TestCompactionDoesNotReplaceUnreadableContext changes nothing if the file that it
// would replace cannot be read. Without transactions, nothing else protects it.
func TestCompactionDoesNotReplaceUnreadableContext(t *testing.T) {
	ctx, backend := t.Context(), newDefaultLocal(t, t.TempDir())
	conf := recoveryConfig()
	conf.RecentContextItems = 1
	writer, err := NewEngine(backend, conf)
	require.NoError(t, err)
	saveTurns(t, writer, "one", "two", "three")
	current := runtimeContextPath(recoverySession)
	events, err := writer.loadContextEvents(ctx, recoveryProject, current)
	require.NoError(t, err)
	before := turnSnapshot(t, backend)

	engine, err := NewEngine(unreadableStorage{backend, current}, conf)
	require.NoError(t, err)
	require.ErrorIs(t, engine.compactRuntimeContext(
		ctx, recoveryProject, recoverySession, events, 0), errBackendFault)
	require.Equal(t, before, turnSnapshot(t, backend))
}

// TestBeforeTurnLocalSearchTimeoutIsOptional expires only the time limit of the
// local search. The complete prompt is still returned, but a canceled or expired
// request still fails.
func TestBeforeTurnLocalSearchTimeoutIsOptional(t *testing.T) {
	root := t.TempDir()
	writer, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
	require.NoError(t, err)
	saveTurns(t, writer, "one")

	backend, err := local.NewEngine(local.Config{
		RootDir: root, Limits: local.Limits{SearchTimeout: time.Nanosecond},
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, backend.Close()) })
	_, err = backend.Search(t.Context(), recoveryProject, "one", "/memory/"+recoverySession, 1)
	require.ErrorIs(t, err, context.DeadlineExceeded, "the limit of the search must expire")

	engine, err := NewEngine(backend, recoveryConfig())
	require.NoError(t, err)
	input := BeforeTurnInput{
		Project: recoveryProject, SessionID: recoverySession, TurnID: "query",
		CurrentInput: recoveryInput("one").InputItems,
	}
	out, err := engine.BeforeTurn(t.Context(), input)
	require.NoError(t, err)
	require.Contains(t, out.InputItems, input.CurrentInput[0])
	require.NotEmpty(t, out.RecallFactIDs)

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = engine.BeforeTurn(canceled, input)
	require.ErrorIs(t, err, context.Canceled)
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	_, err = engine.BeforeTurn(expired, input)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}
