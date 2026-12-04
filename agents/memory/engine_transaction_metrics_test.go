package memory

import (
	"context"
	"testing"

	"github.com/Laisky/errors/v2"
	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v7/agents/memory/storage"
)

// TestTransactionalOptionalMetricsFaults ensures corrupt telemetry does not block
// assembly or persistence. For a custom transaction view without optional writes,
// even a partially applied telemetry write rolls back.
func TestTransactionalOptionalMetricsFaults(t *testing.T) {
	for _, corrupt := range []bool{true, false} {
		name := "partial_write"
		if corrupt {
			name = "malformed"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			backend := newTurnBackend(t)
			seed, err := NewEngine(backend, recoveryConfig())
			require.NoError(t, err)
			require.NoError(t, seed.AfterTurn(ctx, recoveryInput("one")))
			path := metaMetricsPath(recoverySession)
			if corrupt {
				require.NoError(t, backend.Transaction(ctx, recoveryProject, recoverySession, func(view storage.Engine) error {
					return view.Write(ctx, recoveryProject, path, "{malformed", storage.WriteModeTruncate, 0)
				}))
			}
			oldMetrics := turnSnapshot(t, backend)[path]
			fault := &metricsWriteFaultBackend{TransactionalEngine: backend, active: !corrupt}
			engine, err := NewEngine(fault, recoveryConfig())
			require.NoError(t, err)
			recall, err := engine.BeforeTurn(ctx, BeforeTurnInput{
				Project: recoveryProject, SessionID: recoverySession, TurnID: "query", CurrentInput: recoveryInput("one").InputItems,
			})
			require.NoError(t, err)
			require.NotEmpty(t, recall.RecallFactIDs)
			require.NoError(t, engine.AfterTurn(ctx, recoveryInput("two")))
			if !corrupt {
				require.Equal(t, 2, fault.fired, "both optional writes must actually be attempted")
			}
			snapshot := turnSnapshot(t, backend)
			require.Equal(t, oldMetrics, snapshot[path], "no failed telemetry changes may commit")
			require.Contains(t, snapshot[metaStatePath(recoverySession)], "two")
			require.Contains(t, snapshot[metaWatermarksPath(recoverySession)], "two")
			require.Contains(t, snapshot[activeFactsIndexPath(recoverySession)], "two")
			require.Contains(t, snapshot[runtimeContextPath(recoverySession)], "two")
			require.NoError(t, engine.AfterTurn(ctx, recoveryInput("two")))
			require.Equal(t, snapshot, turnSnapshot(t, backend), "retry must not replay the committed turn")
		})
	}
}

type metricsWriteFaultBackend struct {
	storage.TransactionalEngine
	active bool
	fired  int
}

// TransactionOwner opts in: this wrapper overrides Transaction and its view.
func (backend *metricsWriteFaultBackend) TransactionOwner() storage.Engine { return backend }

func (backend *metricsWriteFaultBackend) Transaction(ctx context.Context, project, session string, fn func(storage.Engine) error) error {
	return backend.TransactionalEngine.Transaction(ctx, project, session, func(view storage.Engine) error {
		return fn(&metricsWriteFaultView{Engine: view, backend: backend})
	})
}

type metricsWriteFaultView struct {
	storage.Engine
	backend *metricsWriteFaultBackend
}

func (view *metricsWriteFaultView) Write(ctx context.Context, project, path, body string, mode storage.WriteMode, offset int64) error {
	if err := view.Engine.Write(ctx, project, path, body, mode, offset); err != nil {
		return err
	}
	if view.backend.active && path == metaMetricsPath(recoverySession) {
		view.backend.fired++
		return errors.New("injected failure after metrics write")
	}
	return nil
}
