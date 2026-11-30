package memory

import (
	"context"
	"strings"
	"time"

	"github.com/Laisky/errors/v2"

	storageengine "github.com/Laisky/go-utils/v6/agents/memory/storage"
)

// hasTransactionBackend reports whether the outer storage owns a durable
// transaction boundary. A transaction-bound engine does not re-enter it.
func (engine *StandardEngine) hasTransactionBackend() bool {
	_, ok := engine.storage.(storageengine.TransactionalEngine)
	return ok
}

// inTransaction reports whether persistence failures must abort the active unit.
func (engine *StandardEngine) inTransaction() bool {
	_, ok := engine.storage.(*transactionStorage)
	return ok
}

// transaction runs fn against an isolated storage view without changing shared
// engine fields or duplicating the business logic.
func (engine *StandardEngine) transaction(
	ctx context.Context, project, sessionID string, fn func(*StandardEngine) error,
) error {
	if strings.TrimSpace(project) == "" {
		return errors.New("project is required")
	}
	if err := validateSessionID(sessionID); err != nil {
		return errors.Wrap(err, "validate memory transaction session")
	}
	if err := ctx.Err(); err != nil {
		return errors.Wrap(err, "start memory transaction")
	}
	backend := engine.storage.(storageengine.TransactionalEngine)
	var metrics optionalMetrics
	if err := backend.Transaction(ctx, project, sessionID, func(view storageengine.Engine) error {
		storage := &transactionStorage{view: view}
		bound := *engine
		bound.storage = storage
		if err := fn(&bound); err != nil {
			return err
		}
		if storage.err != nil {
			return errors.Wrap(storage.err, "abort failed memory storage operation")
		}
		if err := ctx.Err(); err != nil {
			return errors.Wrap(err, "finish memory transaction")
		}
		metrics = storage.metrics
		return nil
	}); err != nil {
		return errors.Wrap(err, "memory transaction")
	}
	engine.persistOptionalMetrics(ctx, backend, project, sessionID, metrics)
	return nil
}

// transactionResult returns output for a successful or visibly published unit,
// but does not expose output from an aborted transaction.
func transactionResult[T any](
	ctx context.Context, engine *StandardEngine, project, sessionID string, fn func(*StandardEngine) (T, error),
) (T, error) {
	var out T
	err := engine.transaction(ctx, project, sessionID, func(bound *StandardEngine) error {
		var err error
		out, err = fn(bound)
		return err
	})
	if err != nil {
		if _, published := storageengine.PublishedCommit(err); !published {
			var zero T
			return zero, err
		}
	}
	return out, err
}

// transactionStorage remembers failed storage operations, including best-effort
// reads and writes whose errors the legacy implementation intentionally suppresses.
type transactionStorage struct {
	view    storageengine.Engine
	err     error
	metrics optionalMetrics
}

var _ storageengine.Engine = (*transactionStorage)(nil)

// Write forwards a mutation and remembers its first failure for transaction abort.
func (storage *transactionStorage) Write(
	ctx context.Context, project, path, content string, mode storageengine.WriteMode, offset int64,
) error {
	err := storage.view.Write(ctx, project, path, content, mode, offset)
	storage.remember(err)
	return err
}

// Delete forwards a deletion and remembers its first failure for transaction abort.
func (storage *transactionStorage) Delete(ctx context.Context, project, path string, recursive bool) error {
	err := storage.view.Delete(ctx, project, path, recursive)
	storage.remember(err)
	return err
}

// Read forwards a read and remembers its first failure for transaction abort.
func (storage *transactionStorage) Read(
	ctx context.Context, project, path string, offset, length int64,
) (string, error) {
	content, err := storage.view.Read(ctx, project, path, offset, length)
	storage.remember(err)
	return content, err
}

// Stat forwards metadata lookup and remembers its first failure for transaction abort.
func (storage *transactionStorage) Stat(ctx context.Context, project, path string) (storageengine.FileInfo, error) {
	info, err := storage.view.Stat(ctx, project, path)
	storage.remember(err)
	return info, err
}

// List forwards directory listing and remembers its first failure for transaction abort.
func (storage *transactionStorage) List(
	ctx context.Context, project, path string, depth, limit int,
) ([]storageengine.FileInfo, bool, error) {
	entries, more, err := storage.view.List(ctx, project, path, depth, limit)
	storage.remember(err)
	return entries, more, err
}

// Search preserves critical failures but does not latch optional retrieval budget exhaustion.
func (storage *transactionStorage) Search(
	ctx context.Context, project, query, prefix string, limit int,
) ([]storageengine.FileChunk, error) {
	chunks, err := storage.view.Search(ctx, project, query, prefix, limit)
	if !errors.Is(err, storageengine.ErrStorageBudgetExceeded) {
		storage.remember(err)
	}
	return chunks, err
}

// remember retains the first failed storage operation for transaction abort.
func (storage *transactionStorage) remember(err error) {
	if err != nil && storage.err == nil {
		storage.err = err
	}
}

// optionalMetrics describes telemetry queued while required state is prepared.
// It is never written by the required transaction and never replayed after an
// ambiguous business result, so these counters intentionally can undercount.
type optionalMetrics struct {
	ensure bool
	update []func(*MemoryMetrics)
}

// persistOptionalMetrics uses a separate bounded unit so a failed write cannot
// leak partial telemetry or change the result of the required operation.
func (engine *StandardEngine) persistOptionalMetrics(
	ctx context.Context, backend storageengine.TransactionalEngine, project, sessionID string, work optionalMetrics,
) {
	if !work.ensure && len(work.update) == 0 {
		return
	}
	const timeout = 250 * time.Millisecond
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_ = backend.Transaction(ctx, project, sessionID, func(view storageengine.Engine) error {
		bound := *engine
		bound.storage = view
		if len(work.update) == 0 {
			return bound.ensureMetrics(ctx, project, sessionID)
		}
		return bound.mutateMetrics(ctx, project, sessionID, func(metrics *MemoryMetrics) {
			for _, update := range work.update {
				update(metrics)
			}
		})
	})
}
