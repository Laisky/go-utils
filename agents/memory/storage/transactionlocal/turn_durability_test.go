//go:build linux

package transactionlocal

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v6/agents/memory"
	"github.com/Laisky/go-utils/v6/agents/memory/storage"
	"github.com/Laisky/go-utils/v6/agents/memory/storage/local"
)

// TestAfterTurnDurabilityRetryPreservesExactState compares every persisted file
// except optional, separately committed telemetry, to a normally committed reference
// store before and after independent retry.
func TestAfterTurnDurabilityRetryPreservesExactState(t *testing.T) {
	for _, prior := range []bool{false, true} {
		name := "first"
		if prior {
			name = "subsequent"
		}
		t.Run(name, func(t *testing.T) {
			reference, subject := newTestEngine(t), newTestEngine(t)
			config := memory.Config{TimeNow: func() time.Time {
				return time.Date(2026, time.November, 30, 12, 0, 0, 0, time.UTC)
			}, HeuristicClient: durabilityTestHeuristic{}}
			baseline, err := memory.NewEngine(reference, config)
			require.NoError(t, err)
			writer, err := memory.NewEngine(subject, config)
			require.NoError(t, err)
			previous, current := durabilityTurn("previous"), durabilityTurn("current")
			if prior {
				require.NoError(t, baseline.AfterTurn(t.Context(), previous))
				require.NoError(t, writer.AfterTurn(t.Context(), previous))
			}
			require.NoError(t, baseline.AfterTurn(t.Context(), current))
			receipt, _ := splitDurabilityRecords(snapshotFiles(t, reference))
			var previousMetrics map[string]string
			if prior {
				_, previousMetrics = splitDurabilityRecords(snapshotFiles(t, subject))
			}
			require.Greater(t, len(receipt), 6, "exercise the persisted turn and derived state")
			subject.commitSync = func(string) error { return os.ErrPermission }
			err = writer.AfterTurn(t.Context(), current)
			requireUncertainDurability(t, err)
			assertDurabilityRecords(t, subject, receipt, previousMetrics)
			before, err := subject.current()
			require.NoError(t, err)

			independent, err := NewEngine(local.Config{RootDir: subject.root})
			require.NoError(t, err)
			retry, err := memory.NewEngine(independent, config)
			require.NoError(t, err)
			independent.commitSync = func(string) error { return os.ErrPermission }
			requireUncertainDurability(t, retry.AfterTurn(t.Context(), current))
			assertDurabilityRecords(t, independent, receipt, previousMetrics)

			barriers := 0
			independent.commitSync = func(path string) error {
				barriers++
				return syncDirectory(path)
			}
			require.NoError(t, retry.AfterTurn(t.Context(), current))
			require.Equal(t, 1, barriers)
			after, err := independent.current()
			require.NoError(t, err)
			require.Equal(t, before, after, "a retry must not republish a generation")
			assertDurabilityRecords(t, independent, receipt, previousMetrics)
		})
	}
}

// splitDurabilityRecords distinguishes the precise optional metrics file from
// the required business state, including both canonical and compatibility views.
func splitDurabilityRecords(records map[string]string) (map[string]string, map[string]string) {
	metrics := map[string]string{}
	for path, body := range records {
		if strings.HasSuffix(path, "/meta/metrics.json") {
			metrics[path] = body
			delete(records, path)
		}
	}
	return records, metrics
}

// assertDurabilityRecords verifies complete business state and no optional
// telemetry changes when required-state acknowledgement was lost.
func assertDurabilityRecords(t *testing.T, engine *Engine, receipt, previousMetrics map[string]string) {
	t.Helper()
	business, metrics := splitDurabilityRecords(snapshotFiles(t, engine))
	require.Equal(t, receipt, business)
	if previousMetrics == nil {
		require.Empty(t, metrics)
	} else {
		require.Equal(t, previousMetrics, metrics)
	}
}

// requireUncertainDurability checks the recoverable outcome without asserting private error text.
func requireUncertainDurability(t *testing.T, err error) {
	t.Helper()
	require.ErrorIs(t, err, os.ErrPermission)
	outcome, ok := storage.PublishedCommit(err)
	require.True(t, ok)
	require.Equal(t, storage.CommitOutcomeUncertain, outcome)
}

// snapshotFiles reads all persisted records, including generated and compatibility views.
func snapshotFiles(t *testing.T, engine *Engine) map[string]string {
	t.Helper()
	root, err := engine.current()
	require.NoError(t, err)
	require.NotEmpty(t, root)
	dir := os.DirFS(root)
	files := make(map[string]string)
	require.NoError(t, fs.WalkDir(dir, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := fs.ReadFile(dir, path)
		if err != nil {
			return err
		}
		files[path] = string(data)
		return nil
	}))
	return files
}

// durabilityTurn returns an immutable and distinguishable synthetic input.
func durabilityTurn(id string) memory.AfterTurnInput {
	return memory.AfterTurnInput{Project: "project", SessionID: "session", TurnID: id, UserID: "test-user",
		InputItems: []memory.ResponseItem{{Type: "message", Role: "user",
			Content: []memory.ResponseContentPart{{Type: "input_text", Text: id}}}}}
}

// durabilityTestHeuristic emits stable facts so the comparison includes derived persistence.
type durabilityTestHeuristic struct{}

// ExtractAndMergeFacts returns one deterministic fact for each turn.
func (durabilityTestHeuristic) ExtractAndMergeFacts(_ context.Context, v memory.HeuristicFactInput) (memory.HeuristicFactResult, error) {
	return memory.HeuristicFactResult{UpdatedFacts: []memory.MemoryFact{
		{ID: v.TurnID, FactID: v.TurnID, Key: v.TurnID, Value: v.TurnID, Type: "upsert", Tier: "L0"},
	}}, nil
}
