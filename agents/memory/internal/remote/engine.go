// Package remote adds atomic multi-file transactions to storage whose only
// concurrency primitive is a conditional write to one file.
//
// Each session has one control file, changed only by compare-and-swap:
//
//	idle -> locked (a lease) -> committed (holds the redo journal) -> idle
//
// Writing "committed" is the only commit point. It is conditioned on the version
// created by taking the lease, so an owner whose lease was taken over can no
// longer commit. Each data file is then changed on condition of the version it
// had before the transaction. Any client can therefore finish a committed
// transaction, and repeated or competing attempts apply each change once.
//
// A waiter takes over a lease only after seeing the same control version for the
// whole lease duration on its own monotonic clock, so clock differences between
// clients are harmless. Control files are never deleted and versions are never
// reused, so a delayed request cannot match a later state. One case remains: a
// create delayed until after a later transaction deleted that same file could
// recreate it, because a condition cannot express "never existed". Memory only
// deletes dated shards at least one retention period after creating them.
package remote

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Laisky/errors/v2"
	"github.com/Laisky/zap"

	"github.com/Laisky/go-utils/v6/agents/files"
	"github.com/Laisky/go-utils/v6/agents/memory/internal/txn"
	"github.com/Laisky/go-utils/v6/agents/memory/storage"
	"github.com/Laisky/go-utils/v6/log"
)

const (
	defaultLease = 15 * time.Second
	defaultGrace = time.Second
	maxLease     = 5 * time.Minute
	minPoll      = 10 * time.Millisecond
	maxPoll      = 500 * time.Millisecond
	// cleanupTimeout bounds work that may continue after the caller's context
	// ends: resolving a commit, applying it, and releasing the lease. Other
	// clients can do all of it later. cleanupGrace is how much of that time may
	// remain once the caller's context has ended.
	cleanupTimeout = time.Minute
	cleanupGrace   = 3 * time.Second
	// completedWindow is how many finished transactions a control file remembers
	// to resolve a lost commit acknowledgement.
	completedWindow = 64
	resolveAttempts = 8
	applyAttempts   = 16
)

// ErrLeaseLost reports that another client took over the session before this
// transaction committed, so none of its changes were applied.
var ErrLeaseLost = errors.New("memory session lease was taken over before commit")

// Engine is a storage.TransactionalEngine over versioned storage. Its ordinary
// operations follow the storage contract: a missing file or directory is empty
// and deleting one succeeds. They do not take part in transactions.
type Engine struct {
	store files.VersionedStorage
	lease time.Duration
	grace time.Duration
	now   func() time.Time

	mu       sync.Mutex
	observed map[string]observation
}

// observation is when this process first saw a control version. It outlives one
// call, so callers with short deadlines still reach a takeover eventually.
type observation struct {
	version string
	since   time.Time
}

// lease is this client's ownership of a session, proven by its control version.
type lease struct {
	session
	control control
	version string
	renewed time.Time
}

// sizeLimited is versioned storage with a known limit for one file's size.
type sizeLimited interface {
	// FileSizeLimit returns the limit in bytes, or a value below one if unlimited.
	FileSizeLimit() int64
}

var _ storage.TransactionalEngine = (*Engine)(nil)

// Options overrides protocol timing. Zero fields select the defaults.
type Options struct {
	// Lease is how long a silent owner keeps a session.
	Lease time.Duration
	// Grace is how long a committed transaction is left to its owner to apply.
	Grace time.Duration
	// Now reads the local clock that times leases; it must be monotonic.
	Now func() time.Time
}

// New creates a transactional engine over store. Whether the server enforces
// versions is only known per request; see files.ErrVersioningUnsupported.
func New(store files.VersionedStorage, opts Options) *Engine {
	if opts.Lease <= 0 {
		opts.Lease = defaultLease
	}
	if opts.Grace <= 0 {
		opts.Grace = defaultGrace
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Engine{
		store: store, lease: opts.Lease, grace: opts.Grace, now: opts.Now, observed: map[string]observation{},
	}
}

// TransactionOwner implements storage.TransactionalEngine.
func (engine *Engine) TransactionOwner() storage.Engine { return engine }

// Transaction runs fn on a staged view of one session and commits its changes
// atomically. It serializes all transactions of that session across clients. The
// view may read the whole project but only change files below
// /memory/<sessionID>, and only with valid UTF-8 content. Reads of other sessions
// are not coordinated with their transactions.
//
// It returns files.ErrVersioningUnsupported, before calling fn, when the server
// does not enforce versions. Otherwise an error means that nothing was committed,
// unless storage.PublishedCommit reports a committed transaction that the next
// operation will finish, or the error is files.ErrOutcomeUnknown.
func (engine *Engine) Transaction(
	ctx context.Context, project, sessionID string, fn func(storage.Engine) error,
) (err error) {
	if err = txn.ValidateSession(sessionID); err != nil {
		return errors.Wrap(err, "validate transaction session")
	}
	supported, err := engine.store.SupportsVersions(ctx, project)
	if err != nil {
		return errors.Wrap(err, "check transaction support")
	}
	if !supported {
		return errors.WithStack(files.ErrVersioningUnsupported)
	}
	sum := sha256.Sum256([]byte(sessionID))
	held, err := engine.acquire(ctx, session{
		project: project, name: sessionID, path: "/.memory-txn/" + hex.EncodeToString(sum[:]) + ".json",
	})
	if err != nil {
		return errors.Wrap(err, "lock memory session")
	}
	settled := false
	defer func() {
		if settled {
			return
		}
		if releaseErr := engine.release(ctx, held); releaseErr != nil {
			if err == nil { // Read-only work may have seen another client's commit.
				err = errors.Wrap(releaseErr, "finish read-only memory transaction")
				return
			}
			log.Shared.Debug("memory session lease was not released and will expire", zap.Error(releaseErr))
		}
	}()

	base := &snapshot{engine: engine, held: held, versions: map[string]string{}}
	view := txn.NewView(base, txn.Options{Project: project, Session: sessionID, CheckContent: checkUTF8})
	defer view.Close()
	if err = fn(view); err != nil {
		return errors.WithStack(err)
	}
	if base.err != nil {
		return errors.Wrap(base.err, "read transaction snapshot")
	}
	if err = ctx.Err(); err != nil {
		return errors.Wrap(err, "finish memory transaction")
	}
	changes := view.Changes()
	if len(changes) == 0 {
		return nil
	}
	if err = engine.checkSizes(changes); err != nil {
		return err
	}
	for index := range changes {
		changes[index].BaseVersion = base.versions[changes[index].Path]
	}
	settled, err = engine.commit(ctx, held, changes)
	return err
}

// acquire takes the session's lease, first finishing an abandoned commit.
func (engine *Engine) acquire(ctx context.Context, target session) (held *lease, err error) {
	owner, err := txn.NewID()
	if err != nil {
		return nil, errors.Wrap(err, "identify lease owner")
	}
	requested := false
	defer func() {
		if err != nil && requested {
			engine.abandon(ctx, target, owner)
		}
	}()
	for wait := minPoll; ; wait = min(2*wait, maxPoll) {
		current, version, readErr := engine.readControl(ctx, target)
		if readErr != nil {
			return nil, readErr
		}
		if current.State == stateLocked && current.Owner == owner {
			// A request with a lost acknowledgement had succeeded.
			engine.forget(target)
			return &lease{session: target, control: current, version: version, renewed: engine.now()}, nil
		}
		free := current.State == stateIdle
		switch {
		case current.State == stateCommitted && engine.unchangedFor(target, version, engine.grace):
			if err = engine.finish(ctx, target, current, version); err != nil {
				return nil, errors.Wrap(err, "finish pending memory transaction")
			}
			continue
		case current.State == stateLocked:
			free = engine.unchangedFor(target, version, current.leaseDuration())
		}
		if free {
			next := current.next(stateLocked)
			next.Owner, next.LeaseMS = owner, engine.lease.Milliseconds()
			requested = true
			// Time the lease from before the request, never from its response.
			started := engine.now()
			newVersion, writeErr := engine.writeControl(ctx, target, &next, version)
			if writeErr == nil {
				engine.forget(target)
				return &lease{session: target, control: next, version: newVersion, renewed: started}, nil
			}
			if !errors.Is(writeErr, files.ErrVersionConflict) && !errors.Is(writeErr, files.ErrOutcomeUnknown) {
				return nil, writeErr
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, errors.Wrap(ctx.Err(), "wait for memory session")
		case <-timer.C:
		}
	}
}

// abandon releases a lease whose request was sent but not confirmed in time.
func (engine *Engine) abandon(ctx context.Context, target session, owner string) {
	ctx, cancel := detach(ctx)
	defer cancel()
	current, version, err := engine.readControl(ctx, target)
	if err == nil && current.State == stateLocked && current.Owner == owner {
		err = engine.release(ctx, &lease{session: target, control: current, version: version})
	}
	if err != nil {
		log.Shared.Debug("memory session lease was not released and will expire", zap.Error(err))
	}
}

// renew extends the lease when a third of it has passed. It runs before each
// snapshot operation, so a transaction needs no background goroutine.
func (engine *Engine) renew(ctx context.Context, held *lease) error {
	if engine.now().Sub(held.renewed) < engine.lease/3 {
		return nil
	}
	next := held.control
	started := engine.now()
	version, err := engine.writeControl(ctx, held.session, &next, held.version)
	if errors.Is(err, files.ErrOutcomeUnknown) {
		// Only this owner writes while the control names it.
		if current, live, readErr := engine.readControl(ctx, held.session); readErr == nil &&
			current.State == stateLocked && current.Owner == held.control.Owner {
			next, version, err = current, live, nil
		}
	}
	if err != nil {
		return lostLease(err)
	}
	held.control, held.version, held.renewed = next, version, started
	return nil
}

// release returns the session to idle. Success proves that no other client
// changed the session while the lease was held.
func (engine *Engine) release(ctx context.Context, held *lease) error {
	ctx, cancel := detach(ctx)
	defer cancel()
	for range resolveAttempts {
		next := held.control.next(stateIdle)
		_, err := engine.writeControl(ctx, held.session, &next, held.version)
		if err == nil {
			return nil
		}
		if !errors.Is(err, files.ErrOutcomeUnknown) {
			return lostLease(err)
		}
		current, version, readErr := engine.readControl(ctx, held.session)
		if readErr != nil {
			return errors.Join(err, readErr)
		}
		if current.Nonce == next.Nonce {
			return nil
		}
		if version != held.version {
			// Another client may already have used the session after this release
			// succeeded, or after the lease was lost. Treat it as lost.
			return lostLease(err)
		}
	}
	return errors.New("release of the memory session was not confirmed")
}

// checkSizes rejects files over the server's size limit while the transaction can
// still be abandoned. After the commit point, the server would refuse such a
// change each time, and the session could not be used.
func (engine *Engine) checkSizes(changes []txn.Change) error {
	limited, ok := engine.store.(sizeLimited)
	if !ok || limited.FileSizeLimit() <= 0 {
		return nil
	}
	for _, change := range changes {
		size := int64(len(change.Data))
		if change.Kind == txn.KindAppend {
			size += change.BaseSize
		}
		if size > limited.FileSizeLimit() && !change.Optional {
			return errors.Wrapf(files.ErrStorageBudgetExceeded,
				"%s would have %d bytes, over the server's limit of %d (MaxFileBytes)",
				change.Path, size, limited.FileSizeLimit())
		}
	}
	return nil
}

// commit publishes changes and applies them. settled means that the lease no
// longer needs to be released.
func (engine *Engine) commit(
	ctx context.Context, held *lease, changes []txn.Change,
) (settled bool, err error) {
	id, err := txn.NewID()
	if err != nil {
		return false, errors.Wrap(err, "identify memory transaction")
	}
	frame, err := txn.Record{ID: id, Project: held.project, Session: held.name, Changes: changes}.Encode()
	if err != nil {
		return false, errors.Wrap(err, "encode memory transaction")
	}
	next := held.control.next(stateCommitted)
	next.ID, next.Journal = id, frame
	for _, change := range changes {
		next.minBytes = max(next.minBytes, len(change.Data))
	}
	version, err := engine.writeControl(ctx, held.session, &next, held.version)
	// The commit may exist now, so nothing below depends on the caller's context.
	ctx, cancel := detach(ctx)
	defer cancel()
	if err != nil {
		var finished bool
		if version, finished, err = engine.resolve(ctx, held, id, err); err != nil || finished {
			return true, err
		}
	}
	return true, storage.NewCommitError(
		engine.finish(ctx, held.session, next, version), storage.CommitOutcomeDurable)
}

// resolve determines the result of an unsuccessful commit request. It returns the
// committed control version, or finished when another client has completed the
// transaction. An error other than files.ErrOutcomeUnknown proves an abort: the
// lease's version is gone, so even a delayed request can no longer succeed.
func (engine *Engine) resolve(
	ctx context.Context, held *lease, id string, cause error,
) (version string, finished bool, err error) {
	unknown := errors.Is(cause, files.ErrOutcomeUnknown)
	if !unknown && !errors.Is(cause, files.ErrVersionConflict) {
		return "", false, errors.Join(errors.Wrap(cause, "commit memory transaction"), engine.release(ctx, held))
	}
	lastErr := cause
	for attempt := range resolveAttempts {
		if attempt > 0 && !pause(ctx, time.Duration(attempt)*minPoll) {
			break
		}
		current, live, readErr := engine.readControl(ctx, held.session)
		switch {
		case readErr != nil:
			lastErr = readErr
			continue
		case current.State == stateCommitted && current.ID == id:
			return live, false, nil
		case slices.Contains(current.Completed, id):
			return "", true, nil
		case live != held.version:
			if current.Commits-held.control.Commits >= completedWindow {
				return "", false, errors.Join(errors.WithStack(files.ErrOutcomeUnknown), cause)
			}
			return "", false, lostLease(cause)
		}
		// The request has not been applied, but might still be in flight. Moving
		// the control version makes it fail.
		next := held.control.next(stateIdle)
		if _, lastErr = engine.writeControl(ctx, held.session, &next, held.version); lastErr == nil {
			return "", false, errors.New("memory transaction was not committed: " + cause.Error())
		}
	}
	return "", false, errors.Join(errors.WithStack(files.ErrOutcomeUnknown), cause, lastErr)
}

// finish applies a committed transaction and returns its session to idle. Several
// clients may do this concurrently.
func (engine *Engine) finish(ctx context.Context, target session, current control, version string) error {
	record, err := txn.Decode(current.Journal, target.project)
	if err != nil {
		return errors.Wrap(err, "read committed memory transaction")
	}
	if record.ID != current.ID || record.Session != target.name {
		return errors.New("committed memory transaction belongs to another session")
	}
	for _, change := range record.Changes {
		superseded, err := engine.apply(ctx, target, version, change)
		if superseded {
			return nil
		}
		if err != nil && !change.Optional {
			return errors.Wrapf(err, "apply %s", change.Path)
		}
	}
	for range resolveAttempts {
		next := current.next(stateIdle)
		next.Commits++
		next.Completed = append(slices.Clone(current.Completed), current.ID)
		next.Completed = next.Completed[max(0, len(next.Completed)-completedWindow):]
		_, err = engine.writeControl(ctx, target, &next, version)
		if err == nil {
			return nil
		}
		if !errors.Is(err, files.ErrVersionConflict) && !errors.Is(err, files.ErrOutcomeUnknown) {
			break
		}
		live, readErr := engine.currentVersion(ctx, target)
		if readErr == nil && live != version {
			return nil // Finished, by this request or by another client.
		}
	}
	return errors.Wrap(err, "finish memory transaction")
}

// apply makes one change visible exactly once. superseded means that another
// client has finished the whole transaction, so this client must stop.
//
// Only transactions change memory files. If something else did since the
// snapshot, its data is kept where possible: appended data is added after it, a
// changed file is not deleted, and only a full replacement takes precedence, as
// with any unconditional write. The session is checked after reading the file and
// before adopting the file's version, so a delayed client cannot overwrite the
// result of a later transaction.
func (engine *Engine) apply(
	ctx context.Context, target session, controlVersion string, change txn.Change,
) (superseded bool, err error) {
	base := change.BaseVersion
	for attempt := range applyAttempts {
		if attempt > 0 && !pause(ctx, min(time.Duration(attempt)*minPoll, maxPoll)) {
			return false, errors.Wrap(ctx.Err(), "apply change")
		}
		switch change.Kind {
		case txn.KindDelete:
			err = engine.store.DeleteVersion(ctx, target.project, change.Path, base)
		case txn.KindAppend:
			_, err = engine.store.WriteVersion(
				ctx, target.project, change.Path, change.Data, files.WriteModeAppend, 0, base)
		default:
			_, err = engine.store.WriteVersion(
				ctx, target.project, change.Path, change.Data, files.WriteModeTruncate, 0, base)
		}
		if err == nil {
			return false, nil
		}
		if !errors.Is(err, files.ErrVersionConflict) && !errors.Is(err, files.ErrOutcomeUnknown) {
			return false, errors.Wrap(err, "change file")
		}
		version, done, readErr := engine.observe(ctx, target.project, change)
		if readErr != nil {
			err = errors.Join(err, readErr)
			continue
		}
		if version == base {
			continue // Not applied yet; repeating the same condition is safe.
		}
		if done {
			return false, nil
		}
		live, readErr := engine.currentVersion(ctx, target)
		if readErr != nil {
			err = errors.Join(err, readErr)
			continue
		}
		if live != controlVersion {
			return true, nil
		}
		if change.Kind == txn.KindDelete {
			return false, nil
		}
		base = version
	}
	return false, errors.Wrap(err, "file kept changing while applying a transaction")
}

// unchangedFor reports whether this process has seen version, without any change,
// for at least duration. It starts timing a newly seen version.
func (engine *Engine) unchangedFor(target session, version string, duration time.Duration) bool {
	engine.mu.Lock()
	defer engine.mu.Unlock()
	key := target.project + "\x00" + target.path
	seen, ok := engine.observed[key]
	if !ok || seen.version != version {
		engine.observed[key] = observation{version: version, since: engine.now()}
		return duration <= 0
	}
	return engine.now().Sub(seen.since) >= duration
}

// forget drops the observation of a session that is owned again.
func (engine *Engine) forget(target session) {
	engine.mu.Lock()
	defer engine.mu.Unlock()
	delete(engine.observed, target.project+"\x00"+target.path)
}

// lostLease classifies a definite version conflict as a lost lease.
func lostLease(err error) error {
	if errors.Is(err, files.ErrVersionConflict) {
		return errors.Join(errors.WithStack(ErrLeaseLost), err)
	}
	return err
}

// detach returns a context for work that may outlive ctx. It ends after
// cleanupTimeout, or cleanupGrace after ctx ends if that is earlier. It keeps the
// values of ctx, including an MCP budget that the caller must not exceed.
func detach(ctx context.Context) (context.Context, context.CancelFunc) {
	detached, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(cleanupGrace, cancel) })
	return detached, func() {
		stop()
		cancel()
	}
}

// pause waits for duration and reports whether ctx is still active.
func pause(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// checkUTF8 rejects content that a JSON transport would silently change.
func checkUTF8(content string) error {
	if !utf8.ValidString(content) {
		return errors.New("remote memory content must be valid UTF-8; " +
			"text-only storage requires ArchiveFormatZstdBase64V1")
	}
	return nil
}
