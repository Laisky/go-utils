package memory

import (
	"context"
	stdErrors "errors"
	"strings"
	"testing"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/stretchr/testify/require"

	storageengine "github.com/Laisky/go-utils/v6/agents/memory/storage"
)

// transactionProbe is a heuristic that reports whether the session is locked.
type transactionProbe struct {
	probe  func() error
	locked bool
}

// ExtractAndMergeFacts tries to use the session from another engine.
func (p *transactionProbe) ExtractAndMergeFacts(context.Context, HeuristicFactInput) (HeuristicFactResult, error) {
	p.locked = p.locked || p.probe() != nil
	return HeuristicFactResult{}, nil
}

// evictingBackend runs a step between two transactions of one operation.
type evictingBackend struct {
	storageengine.TransactionalEngine
	calls  int
	second func()
}

// TransactionOwner opts in: this wrapper overrides Transaction.
func (b *evictingBackend) TransactionOwner() storageengine.Engine { return b }

// Transaction runs the step before the second transaction.
func (b *evictingBackend) Transaction(
	ctx context.Context, project, session string, fn func(storageengine.Engine) error,
) error {
	if b.calls++; b.calls == 2 {
		b.second()
	}
	return b.TransactionalEngine.Transaction(ctx, project, session, fn)
}

// TestEvictedTurnDoesNotBlockSession never calls the model inside a transaction,
// even if the turn's retained ID is removed after the snapshot was taken.
func TestEvictedTurnDoesNotBlockSession(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	conf := recoveryConfig()
	conf.MaxProcessedTurns = 1
	other, err := NewEngine(newDefaultLocal(t, root), conf)
	require.NoError(t, err)
	require.NoError(t, other.AfterTurn(ctx, recoveryInput("one")))
	probe := &transactionProbe{probe: func() error {
		short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		_, err := regressionRecall(short, other)
		return err
	}}
	conf.HeuristicClient = probe
	backend := &evictingBackend{
		TransactionalEngine: newDefaultLocal(t, root).(storageengine.TransactionalEngine),
		second:              func() { require.NoError(t, other.AfterTurn(ctx, recoveryInput("two"))) },
	}
	engine, err := NewEngine(backend, conf)
	require.NoError(t, err)
	require.NoError(t, engine.AfterTurn(ctx, recoveryInput("one")))
	require.False(t, probe.locked, "the model was called while the session was locked")
}

// TestUnsupportedLocksKeepPreviousBehavior keeps local memory working, with a
// warning, where no file lock exists. Other unsupported operations still fail.
func TestUnsupportedLocksKeepPreviousBehavior(t *testing.T) {
	for _, test := range []struct {
		err      error
		fallback bool
	}{{errors.WithStack(storageengine.ErrTransactionsUnsupported), true}, {errors.WithStack(stdErrors.ErrUnsupported), false}} {
		backend := &admissionTransactionBackend{Engine: newMemoryStorageMock(), enter: func(context.Context) error { return test.err }}
		engine, err := NewEngine(backend, recoveryConfig())
		require.NoError(t, err)
		err = engine.AfterTurn(t.Context(), recoveryInput("one"))
		require.Equal(t, test.fallback, err == nil, "%v", err)
	}
}

// TestRankingSampleSkipsBlankText finds an instruction before a long blank output.
func TestRankingSampleSkipsBlankText(t *testing.T) {
	text := func(value string) ResponseItem {
		return ResponseItem{Type: "message", Role: "user", Content: []ResponseContentPart{{Type: "input_text", Text: value}}}
	}
	items := []ResponseItem{
		text(strings.Repeat("filler ", 2000)), text("recall cobalt"), text(strings.Repeat(" ", 8192)), text(strings.Repeat("\n", 8192)),
	}
	require.Contains(t, memoryRankingQuery(items, memoryRecallQuery(items)), "cobalt")
}
