package memory

import (
	"context"
	stdErrors "errors"
	"strings"
	"testing"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/stretchr/testify/require"

	storageengine "github.com/Laisky/go-utils/v7/agents/memory/storage"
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

// upgradedBackend has no transactions until its second one, like an adapter that
// learns during a turn that its FileIO server was upgraded.
type upgradedBackend struct {
	storageengine.TransactionalEngine
	calls  int
	active bool
}

// TransactionOwner opts in: this wrapper overrides Transaction.
func (b *upgradedBackend) TransactionOwner() storageengine.Engine { return b }

// Transaction rejects the first call before its callback, and then works.
func (b *upgradedBackend) Transaction(
	ctx context.Context, project, session string, fn func(storageengine.Engine) error,
) error {
	if b.calls++; b.calls == 1 {
		return errors.WithStack(storageengine.ErrTransactionsUnsupported)
	}
	return b.TransactionalEngine.Transaction(ctx, project, session, func(view storageengine.Engine) error {
		b.active = true
		defer func() { b.active = false }()
		return fn(view)
	})
}

// upgradeHeuristic records which turns used the model, and whether any call was
// made inside a transaction.
type upgradeHeuristic struct {
	backend *upgradedBackend
	turns   []string
	locked  bool
}

// ExtractAndMergeFacts returns one fact for the turn.
func (h *upgradeHeuristic) ExtractAndMergeFacts(
	ctx context.Context, in HeuristicFactInput,
) (HeuristicFactResult, error) {
	h.turns, h.locked = append(h.turns, in.TurnID), h.locked || h.backend.active
	return recoveryHeuristic{}.ExtractAndMergeFacts(ctx, in)
}

// TestUpgradedStorageDoesNotBlockSession never calls the model inside a
// transaction, even if storage had none when the snapshot was due. That turn is
// still stored, and the next one uses the model again, outside its transaction.
func TestUpgradedStorageDoesNotBlockSession(t *testing.T) {
	ctx := t.Context()
	backend := &upgradedBackend{
		TransactionalEngine: newDefaultLocal(t, t.TempDir()).(storageengine.TransactionalEngine),
	}
	model := &upgradeHeuristic{backend: backend}
	conf := recoveryConfig()
	conf.HeuristicClient = model
	engine, err := NewEngine(backend, conf)
	require.NoError(t, err)
	require.NoError(t, engine.AfterTurn(ctx, recoveryInput("one")))
	require.Equal(t, 2, backend.calls, "only the snapshot was unsupported")
	require.NoError(t, engine.AfterTurn(ctx, recoveryInput("two")))
	require.False(t, model.locked, "the model was called while the session was locked")
	require.Equal(t, []string{"two"}, model.turns)

	meta, err := engine.loadMeta(ctx, recoveryProject, recoverySession)
	require.NoError(t, err)
	require.Equal(t, []string{"one", "two"}, meta.ProcessedTurnIDs)
	lines, err := engine.loadJSONL(ctx, recoveryProject, legacyLogPath(recoverySession))
	require.NoError(t, err)
	require.Len(t, lines, 2)
	index, err := engine.loadActiveFactsIndex(ctx, recoveryProject, recoverySession)
	require.NoError(t, err)
	require.Len(t, index.Facts, 1)
	for _, fact := range index.Facts {
		require.Equal(t, "two", fact.ID)
	}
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
