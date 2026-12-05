package memory

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/Laisky/zap"

	"github.com/Laisky/go-utils/v7/agents/files"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/remote"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
	storageengine "github.com/Laisky/go-utils/v7/agents/memory/storage"
	"github.com/Laisky/go-utils/v7/agents/memory/storage/atomicfiles"
	"github.com/Laisky/go-utils/v7/log"
)

// diagnosedStorage records storage types already reported as not transactional,
// because applications may create one engine per request.
var diagnosedStorage sync.Map

// ordinaryStorage hides methods that backend only promotes from embedded storage.
type ordinaryStorage struct{ storageengine.Engine }

// withTransactions returns the strongest transaction boundary for backend: its
// own, or one built on versioned files. Other custom storage keeps using its own
// operations. That includes a wrapper that only promotes these capabilities from
// an embedded backend, because they would bypass its Read and Write.
func withTransactions(backend storageengine.Engine) storageengine.Engine {
	transactional, promoted := backend.(storageengine.TransactionalEngine)
	if promoted && isOwner(transactional.TransactionOwner(), backend) {
		return backend
	}
	versioned, ok := backend.(files.VersionedStorage)
	var legacy storageengine.TransactionalEngine
	if ok && isOwner(versioned.VersionOwner(), backend) {
		legacy = remote.New(versioned, remote.Options{})
	}
	if atomic, ok := backend.(files.AtomicStorage); ok && isOwner(atomic.AtomicOwner(), backend) {
		if legacy != nil {
			backend = legacy // preserve legacy missing-file normalization.
		}
		return atomicfiles.New(atomic, backend, legacy)
	}
	if legacy != nil {
		return legacy
	}
	if _, ok := backend.(*txn.View); ok { // Already inside a transaction.
		return backend
	}
	warnNotTransactional(backend, "implement storage.TransactionalEngine or files.VersionedStorage, "+
		"including its owner method")
	if promoted {
		return ordinaryStorage{backend}
	}
	return backend
}

// isOwner reports whether owner is exactly backend, without panicking on values
// that cannot be compared.
func isOwner(owner, backend any) bool {
	value := reflect.ValueOf(backend)
	return owner != nil && value.IsValid() && value.Comparable() && owner == backend
}

// warnNotTransactional reports once per storage type that interrupted or
// concurrent turns are not protected, and how to change that.
func warnNotTransactional(backend storageengine.Engine, remedy string) {
	name := fmt.Sprintf("%T", backend)
	if _, reported := diagnosedStorage.LoadOrStore(name, struct{}{}); !reported {
		log.Shared.Warn("memory storage has no transactions; interrupted or concurrent turns may be "+
			"duplicated or lost, see docs/memory-transactions.md",
			zap.String("storage", name), zap.String("remedy", remedy))
	}
}

// inTransaction reports whether persistence failures must abort the active unit.
func (engine *StandardEngine) inTransaction() bool {
	_, ok := engine.storage.(*transactionStorage)
	return ok
}

// atomically runs fn as one transaction on an engine bound to its view, joining
// an active transaction. Storage without transactions runs fn directly, as it
// always has. That includes a server without file versions and a place without
// file locks, which are detected before fn is called; a transaction that has
// started never falls back.
func (engine *StandardEngine) atomically(
	ctx context.Context, project, sessionID string, fn func(*StandardEngine) error,
) error {
	backend, ok := engine.storage.(storageengine.TransactionalEngine)
	if !ok {
		return errors.Wrap(fn(engine), "run nontransactional memory operation")
	}
	if strings.TrimSpace(project) == "" {
		return errors.New("project is required")
	}
	if err := validateSessionID(sessionID); err != nil {
		return errors.Wrap(err, "validate memory transaction session")
	}
	if err := ctx.Err(); err != nil {
		return errors.Wrap(err, "start memory transaction")
	}
	var metrics optionalMetrics
	started := false
	err := backend.Transaction(ctx, project, sessionID, func(view storageengine.Engine) error {
		started = true
		storage := &transactionStorage{view: view}
		bound := *engine
		bound.storage = storage
		if err := fn(&bound); err != nil {
			return errors.Wrap(err, "run memory transaction operation")
		}
		if storage.err != nil {
			return errors.Wrap(storage.err, "abort failed memory storage operation")
		}
		if err := ctx.Err(); err != nil {
			return errors.Wrap(err, "finish memory transaction")
		}
		metrics = storage.metrics
		return nil
	})
	if !started && errors.Is(err, storageengine.ErrTransactionsUnsupported) {
		warnNotTransactional(engine.storage, "use a filesystem and platform with file locks, "+
			"or a FileIO server that enforces file versions")
		return errors.Wrap(fn(engine), "run fallback memory operation")
	}
	if err != nil {
		return errors.Wrap(err, "memory transaction")
	}
	engine.persistOptionalMetrics(ctx, backend, project, sessionID, metrics)
	return nil
}

// atomicResult is atomically for work that returns a value. Output is returned
// with the error of a published transaction, but never for an aborted one.
func atomicResult[T any](
	ctx context.Context, engine *StandardEngine, project, sessionID string, fn func(*StandardEngine) (T, error),
) (T, error) {
	var out T
	err := engine.atomically(ctx, project, sessionID, func(bound *StandardEngine) error {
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

// atomicRead is atomicResult for work that mainly reads. Earlier versions did not
// need write access for it. If storage refuses the write that starts a
// transaction, for example because of a read-only key or a full disk, fn runs
// without one and cannot write. As in earlier versions, it can then see an
// unfinished commit, and fails only if it depends on a write.
func atomicRead[T any](
	ctx context.Context, engine *StandardEngine, project, sessionID string, fn func(*StandardEngine) (T, error),
) (T, error) {
	out, err := atomicResult(ctx, engine, project, sessionID, fn)
	if !errors.Is(err, txn.ErrCannotStart) {
		return out, err
	}
	log.Shared.Debug("memory is read without a transaction", zap.Error(err))
	bound := *engine
	bound.storage = readOnlyStorage{Engine: engine.storage, cause: err}
	out, err = fn(&bound)
	return out, errors.Wrap(err, "run read-only memory operation")
}

// readOnlyStorage refuses every change. The storage could become writable again
// at any time. A change that is based on an unfinished commit could then replace
// the finished one.
type readOnlyStorage struct {
	storageengine.Engine
	cause error
}

// Write always fails.
func (storage readOnlyStorage) Write(
	context.Context, string, string, string, storageengine.WriteMode, int64,
) error {
	return errors.Wrap(storage.cause, "memory is read-only")
}

// Delete always fails.
func (storage readOnlyStorage) Delete(context.Context, string, string, bool) error {
	return errors.Wrap(storage.cause, "memory is read-only")
}

// transactionStorage remembers failed operations on required state, including
// best-effort reads and writes whose errors the legacy implementation
// intentionally suppresses. Search is optional and is not remembered.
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
	err := errors.Wrap(storage.view.Write(ctx, project, path, content, mode, offset), "write transaction file")
	storage.remember(err)
	return err
}

// Delete forwards a deletion and remembers its first failure for transaction abort.
func (storage *transactionStorage) Delete(ctx context.Context, project, path string, recursive bool) error {
	err := errors.Wrap(storage.view.Delete(ctx, project, path, recursive), "delete transaction file")
	storage.remember(err)
	return err
}

// Read forwards a read and remembers its first failure for transaction abort.
func (storage *transactionStorage) Read(
	ctx context.Context, project, path string, offset, length int64,
) (string, error) {
	content, err := storage.view.Read(ctx, project, path, offset, length)
	err = errors.Wrap(err, "read transaction file")
	storage.remember(err)
	return content, err
}

// Stat forwards metadata lookup and remembers its first failure for transaction abort.
func (storage *transactionStorage) Stat(ctx context.Context, project, path string) (storageengine.FileInfo, error) {
	info, err := storage.view.Stat(ctx, project, path)
	err = errors.Wrap(err, "stat transaction file")
	storage.remember(err)
	return info, err
}

// List forwards directory listing and remembers its first failure for transaction abort.
func (storage *transactionStorage) List(
	ctx context.Context, project, path string, depth, limit int,
) ([]storageengine.FileInfo, bool, error) {
	entries, more, err := storage.view.List(ctx, project, path, depth, limit)
	err = errors.Wrap(err, "list transaction files")
	storage.remember(err)
	return entries, more, err
}

// Search never aborts the transaction. It only supplies optional retrieval hints,
// and its index or embedding provider can be unavailable while storage is healthy.
func (storage *transactionStorage) Search(
	ctx context.Context, project, query, prefix string, limit int,
) ([]storageengine.FileChunk, error) {
	chunks, err := storage.view.Search(ctx, project, query, prefix, limit)
	return chunks, errors.Wrap(err, "search transaction files")
}

// remember retains the first failed storage operation for transaction abort.
func (storage *transactionStorage) remember(err error) {
	if err != nil && storage.err == nil {
		storage.err = err
	}
}

// optionalWriter is a transaction view that can stage a file, such as telemetry,
// which commits with the transaction but cannot fail it.
type optionalWriter interface {
	WriteOptional(ctx context.Context, project, path, content string) error
}

// optionalStorage accesses optional files, such as telemetry, through a view.
// Unlike transactionStorage, it does not turn a failed operation into a failed
// transaction.
type optionalStorage struct {
	storageengine.Engine
	writer optionalWriter
}

// Write stages one complete optional file.
func (storage optionalStorage) Write(
	ctx context.Context, project, path, content string, _ storageengine.WriteMode, _ int64,
) error {
	return errors.Wrap(storage.writer.WriteOptional(ctx, project, path, content), "stage optional file")
}

// optionalWrites returns an engine whose operations join the active transaction
// but cannot fail it. ok is false without a transaction or view that supports it.
func (engine *StandardEngine) optionalWrites() (optional *StandardEngine, ok bool) {
	active, ok := engine.storage.(*transactionStorage)
	if !ok {
		return nil, false
	}
	writer, ok := active.view.(optionalWriter)
	if !ok {
		return nil, false
	}
	bound := *engine
	bound.storage = optionalStorage{Engine: active.view, writer: writer}
	return &bound, true
}

// optionalMetrics describes telemetry queued while required state is prepared,
// for custom transaction views that cannot stage optional writes. It is never
// replayed after an ambiguous result, so these counters can undercount.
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
	err := backend.Transaction(ctx, project, sessionID, func(view storageengine.Engine) error {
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
	if err != nil {
		log.Shared.Debug("memory metrics were not stored", zap.Error(err))
	}
}
