package storage

import (
	"context"

	"github.com/Laisky/errors/v2"
)

// ErrTransactionsUnsupported reports that storage has proved that it cannot
// provide transactions here, for example because no suitable file lock exists.
var ErrTransactionsUnsupported = errors.New("storage does not support transactions here")

// TransactionalEngine provides durable serializable transactions for memory
// lifecycle operations. Transaction must serialize all operations on the same
// project/session across clients and processes, including reads and maintenance.
// A backend may serialize more broadly. Its callback receives an isolated Engine
// view with read-your-writes behavior; that view must not escape the callback.
// Callers may only change files below /memory/<sessionID> through it.
//
// A backend that finds that it cannot provide transactions must return
// ErrTransactionsUnsupported before calling fn. Memory engines then use its
// ordinary operations and log a warning. They never do so after fn was called. If
// it can return this error while a committed transaction is pending, ordinary
// operations must not be undone when that transaction is recovered later. Local
// storage then discards it, because no call has reported it as finished. A view may
// also implement WriteOptional(ctx, project, path, content) error to stage telemetry
// that commits with the transaction but cannot fail it.
//
// A nil callback result commits every mutation atomically and durably. An error,
// panic, or cancellation observed before commit discards every mutation. A lost commit
// acknowledgement may return an error after commit: the complete committed state
// must be visible to the next transaction, allowing AfterTurn's marker to suppress
// replay. This does not make BeforeTurn metrics or arbitrary management operations
// replay-safe. When known, backends should classify post-publication failures with
// CommitError; callers must not automatically repeat non-idempotent operations.
// Individual operations in the view must not transparently retry a
// non-idempotent mutation after an ambiguous acknowledgement.
//
// Implementations must coordinate every writer to the destination. Wrapping a
// legacy backend with a process-local mutex does not satisfy this contract.
// Storage implementing files.AtomicStorage can be adapted without implementing
// this interface itself. Single-file versioning alone supports the legacy
// memory journal, not native atomicity against ordinary writers or quota.
type TransactionalEngine interface {
	Engine
	// TransactionOwner returns the storage whose operations Transaction uses. An
	// implementation returns itself. A type that embeds transactional storage
	// promotes Transaction, but that bypasses the type's own Read and Write, for
	// example if those encrypt content. Because the promoted TransactionOwner
	// returns the embedded value, memory.NewEngine detects this and uses only the
	// type's ordinary operations. A wrapper that also overrides Transaction, and
	// applies its changes to the view, overrides TransactionOwner to opt in.
	TransactionOwner() Engine
	Transaction(ctx context.Context, project, sessionID string, fn func(Engine) error) error
}
