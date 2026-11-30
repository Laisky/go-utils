//go:build linux

package memory

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	backstorage "github.com/Laisky/go-utils/v6/agents/memory/storage"
	"github.com/Laisky/go-utils/v6/agents/memory/storage/local"
	"github.com/Laisky/go-utils/v6/agents/memory/storage/transactionlocal"
)

// TestBeforeTurnPreservesLargePrompt exercises the real local transaction backend.
func TestBeforeTurnPreservesLargePrompt(t *testing.T) {
	for _, tc := range []struct{ name, text, output string }{
		{name: "limit", text: strings.Repeat("a", 4096)},
		{name: "over", text: strings.Repeat("a", 4097)},
		{name: "5000", text: strings.Repeat("a", 5000)},
		{name: "UTF8", text: strings.Repeat("a", 4095) + "界"},
		{name: "fourMiB", text: strings.Repeat("a", 2<<20), output: strings.Repeat("b", 2<<20)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := newTurnBackend(t)
			engine, err := NewEngine(backend, recoveryConfig())
			require.NoError(t, err)
			items := []ResponseItem{{Type: "message", Role: "user", Content: []ResponseContentPart{{Type: "input_text", Text: tc.text}}}}
			if tc.output != "" {
				items = append(items, ResponseItem{Type: "function_call_output", CallID: "test-call", Output: tc.output})
			}
			query := memoryRecallQuery(items)
			require.NotEmpty(t, query)
			require.LessOrEqual(t, len(query), 4096)
			require.True(t, utf8.ValidString(query))
			out, err := engine.BeforeTurn(t.Context(), BeforeTurnInput{Project: recoveryProject, SessionID: recoverySession, TurnID: "next", CurrentInput: items})
			require.NoError(t, err)
			require.GreaterOrEqual(t, len(out.InputItems), len(items))
			require.Equal(t, items, out.InputItems[len(out.InputItems)-len(items):])
		})
	}
}

// TestBeforeTurnSearchBudgetIsOptional verifies that storage search can exhaust
// its traversal limit without turning a valid request into a failed transaction.
func TestBeforeTurnSearchBudgetIsOptional(t *testing.T) {
	ctx := t.Context()
	backend, err := transactionlocal.NewEngine(local.Config{
		RootDir: privateTransactionRoot(t),
		Limits:  local.Limits{MaxSearchEntries: 1},
	})
	require.NoError(t, err)
	engine, err := NewEngine(backend, recoveryConfig())
	require.NoError(t, err)
	require.NoError(t, engine.AfterTurn(ctx, recoveryInput("seed")))
	_, err = backend.Search(ctx, recoveryProject, "needle", sessionBasePath(recoverySession), 5)
	require.ErrorIs(t, err, local.ErrBudgetExceeded)
	require.ErrorIs(t, err, backstorage.ErrStorageBudgetExceeded)
	items := []ResponseItem{{Type: "message", Role: "user", Content: []ResponseContentPart{{Type: "input_text", Text: "needle"}}}}
	out, err := engine.BeforeTurn(ctx, BeforeTurnInput{
		Project: recoveryProject, SessionID: recoverySession, TurnID: "next", CurrentInput: items,
	})
	require.NoError(t, err)
	require.Equal(t, items[0], out.InputItems[len(out.InputItems)-1])
}

// TestBeforeTurnRanksRecallFromLongInputTail checks the actual memory entry point
// with one place available in each ranked set, not just preservation of prompt bytes.
func TestBeforeTurnRanksRecallFromLongInputTail(t *testing.T) {
	for _, laterItem := range []bool{false, true} {
		t.Run(map[bool]string{true: "later_item", false: "same_item_tail"}[laterItem], func(t *testing.T) {
			ctx := t.Context()
			backend := newTurnBackend(t)
			conf := recoveryConfig()
			conf.RecallFactsLimit, conf.InsightRecallLimit = 1, 1
			engine, err := NewEngine(backend, conf)
			require.NoError(t, err)
			require.NoError(t, backend.Transaction(ctx, recoveryProject, recoverySession, func(view backstorage.Engine) error {
				seed, err := NewEngine(view, conf)
				if err != nil {
					return err
				}
				if err = seed.writeActiveFactsIndex(ctx, recoveryProject, recoverySession, ActiveFactsIndex{
					Facts: map[string]MemoryFact{
						"irrelevant": {FactID: "irrelevant", Key: "other", Value: "unrelated", Confidence: 0.9},
						"target":     {FactID: "target", Key: "deploy", Value: "cobalt", Confidence: 0.7},
					},
				}); err != nil {
					return err
				}
				return seed.appendInsights(ctx, recoveryProject, recoverySession, recoveryTime, []InsightRecord{
					{ID: "irrelevant", Summary: "unrelated", Confidence: 0.9},
					{ID: "target", Summary: "cobalt", Confidence: 0.7},
				})
			}))
			text := strings.Repeat("無", 100_000)
			items := []ResponseItem{{Type: "message", Role: "user", Content: []ResponseContentPart{{Type: "input_text", Text: text}}}}
			if laterItem {
				items = append(items, ResponseItem{Type: "message", Role: "user", Content: []ResponseContentPart{{Type: "input_text", Text: "recall cobalt"}}})
			} else {
				items[0].Content[0].Text += "\nrecall cobalt"
			}
			out, err := engine.BeforeTurn(ctx, BeforeTurnInput{Project: recoveryProject, SessionID: recoverySession, TurnID: "next", CurrentInput: items})
			require.NoError(t, err)
			require.Equal(t, []string{"target"}, out.RecallFactIDs)
			require.Equal(t, []string{"target"}, out.RecallInsightIDs)
			require.Equal(t, items, out.InputItems[len(out.InputItems)-len(items):])
			require.NotContains(t, memoryRecallQuery(items), "cobalt", "the prefix-only backend query is unchanged")
		})
	}
}
