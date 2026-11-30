//go:build linux

package memory

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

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
	items := []ResponseItem{{Type: "message", Role: "user", Content: []ResponseContentPart{{Type: "input_text", Text: "needle"}}}}
	out, err := engine.BeforeTurn(ctx, BeforeTurnInput{
		Project: recoveryProject, SessionID: recoverySession, TurnID: "next", CurrentInput: items,
	})
	require.NoError(t, err)
	require.Equal(t, items[0], out.InputItems[len(out.InputItems)-1])
}
