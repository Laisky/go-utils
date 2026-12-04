package memory

import (
	"context"
	"testing"

	"github.com/Laisky/errors/v2"
	"github.com/stretchr/testify/require"

	storageengine "github.com/Laisky/go-utils/v7/agents/memory/storage"
)

// outcomeBackend simulates a backend that can classify a lost acknowledgement
// after a complete commit, without rerunning the callback internally.
type outcomeBackend struct {
	storageengine.TransactionalEngine
	outcome storageengine.CommitOutcome
	calls   int
}

// TransactionOwner opts in: this wrapper overrides Transaction and its view.
func (backend *outcomeBackend) TransactionOwner() storageengine.Engine { return backend }

// Transaction publishes once and then returns a classified acknowledgement loss.
func (backend *outcomeBackend) Transaction(ctx context.Context, project, session string, fn func(storageengine.Engine) error) error {
	backend.calls++
	if err := backend.TransactionalEngine.Transaction(ctx, project, session, fn); err != nil {
		return err
	}
	return storageengine.NewCommitError(errors.New("synthetic lost acknowledgement"), backend.outcome)
}

// TestTransactionalPublishedOutputs distinguishes result availability from replay
// safety. A published operation returns its output, is never retried internally,
// and has committed its telemetry exactly once together with its other changes.
func TestTransactionalPublishedOutputs(t *testing.T) {
	for _, outcome := range []storageengine.CommitOutcome{storageengine.CommitOutcomeDurable, storageengine.CommitOutcomeUncertain} {
		t.Run(outcomeName(outcome), func(t *testing.T) {
			backend := newTurnBackend(t)
			seed, err := NewEngine(backend, recoveryConfig())
			require.NoError(t, err)
			require.NoError(t, seed.AfterTurn(t.Context(), recoveryInput("one")))
			lost := &outcomeBackend{TransactionalEngine: backend, outcome: outcome}
			engine, err := NewEngine(lost, recoveryConfig())
			require.NoError(t, err)
			in := BeforeTurnInput{Project: recoveryProject, SessionID: recoverySession, TurnID: "next", CurrentInput: recoveryInput("one").InputItems}
			out, err := engine.BeforeTurn(t.Context(), in)
			actual, published := storageengine.PublishedCommit(err)
			require.True(t, published)
			require.Equal(t, outcome, actual)
			require.NotEmpty(t, out.InputItems)
			require.NotEmpty(t, out.RecallFactIDs)
			require.Equal(t, 1, lost.calls)
			reader, err := NewEngine(backend, recoveryConfig())
			require.NoError(t, err)
			first, err := reader.loadMetrics(t.Context(), recoveryProject, recoverySession)
			require.NoError(t, err)
			require.Equal(t, len(out.RecallFactIDs), first.RecallCount, "telemetry commits with its operation")
			// A deliberate repeated invocation is not an invisible recovery retry.
			_, err = engine.BeforeTurn(t.Context(), in)
			require.Error(t, err)
			next, err := reader.loadMetrics(t.Context(), recoveryProject, recoverySession)
			require.NoError(t, err)
			require.Equal(t, 2*first.RecallCount, next.RecallCount)
			require.Equal(t, 2, lost.calls)
			summaries, err := engine.ListDirWithAbstract(t.Context(), recoveryProject, recoverySession, "", 1, 20)
			require.Error(t, err)
			require.NotEmpty(t, summaries, "published summary results remain available")
			confirmed, err := reader.BeforeTurn(t.Context(), in)
			require.NoError(t, err)
			next, err = reader.loadMetrics(t.Context(), recoveryProject, recoverySession)
			require.NoError(t, err)
			require.Equal(t, 2*first.RecallCount+len(confirmed.RecallFactIDs), next.RecallCount)
		})
	}
}

// outcomeName returns a descriptive name for each tested published outcome.
func outcomeName(outcome storageengine.CommitOutcome) string {
	if outcome == storageengine.CommitOutcomeDurable {
		return "durable"
	}
	return "uncertain"
}
