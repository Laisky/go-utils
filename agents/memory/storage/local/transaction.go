package local

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/Laisky/errors/v2"
	"github.com/Laisky/zap"

	"github.com/Laisky/go-utils/v7/agents/memory/internal/fault"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
	memorystorage "github.com/Laisky/go-utils/v7/agents/memory/storage"
	"github.com/Laisky/go-utils/v7/log"
)

// maxJournalBytes bounds a journal read. Encoding cannot exceed this size.
const maxJournalBytes = 3 * txn.MaxBytes

// retiredMarker replaces the start of a fully applied journal. A valid journal
// starts with the zstd magic number, so it cannot start with the marker.
const retiredMarker = "RETIRED\n"

// errJournalTooLarge marks a journal that this version cannot have written.
var errJournalTooLarge = errors.New("pending memory transaction is too large")

// damagedSuffix is followed by a random ID.
const damagedSuffix = ".damaged-"

var _ memorystorage.TransactionalEngine = (*Engine)(nil)

// TransactionOwner implements storage.TransactionalEngine.
func (engine *Engine) TransactionOwner() memorystorage.Engine { return engine }

// Transaction runs fn on an isolated, staged view of one session and commits its
// changes atomically and durably. It serializes with every transaction and with
// ordinary writes of the same session, across engines and processes; different
// sessions do not block each other. The view may read the whole project but only
// change files below /memory/<sessionID>. It cannot delete directories, use one
// path as both a file and a directory, or change one file through two names. fn
// must not use the view after returning, and must not write to the same session
// through this engine.
//
// Changes become durable when their journal record is published, and are then
// applied to the ordinary files in place. If that is interrupted, the next
// operation on the session, in any process, finishes it before continuing, unless
// a program without transactions, such as an older version, has changed the same
// files since. Its newer data is then kept. An error means that nothing was
// committed unless storage.PublishedCommit reports otherwise. A root that cannot be
// written permits read-only transactions. Where files cannot be locked, it returns
// storage.ErrTransactionsUnsupported before calling fn.
func (engine *Engine) Transaction(
	ctx context.Context, project, sessionID string, fn func(memorystorage.Engine) error,
) error {
	if err := txn.ValidateSession(sessionID); err != nil {
		return errors.Wrap(err, "validate transaction session")
	}
	key := sessionKey(sessionID)
	held, err := engine.lockScope(ctx, project, key)
	if err != nil {
		return errors.Wrap(err, "lock memory session")
	}
	defer held.release()
	if err = engine.recoverScope(ctx, held); err != nil {
		if ctx.Err() == nil {
			err = errors.Join(errors.WithStack(txn.ErrCannotStart), err)
		}
		return err
	}
	view := txn.NewView(unlockedEngine{engine: engine, key: key}, txn.Options{
		Project: project, Session: sessionID, ReadOnly: held.readOnly,
	})
	defer view.Close()
	if err = fn(view); err != nil {
		return errors.WithStack(err)
	}
	if err = ctx.Err(); err != nil {
		return errors.Wrap(err, "finish memory transaction")
	}
	changes := view.Changes()
	if len(changes) == 0 {
		return nil
	}
	err = engine.commit(ctx, held, sessionID, changes)
	required := txn.Required(changes)
	if _, published := memorystorage.PublishedCommit(err); err == nil || published || len(required) == len(changes) {
		return err
	}
	// Nothing was committed. Telemetry must not be the reason, for example on a
	// full disk, so try again without it.
	log.Shared.Debug("memory transaction continues without optional changes", zap.Error(err))
	if len(required) == 0 {
		return nil
	}
	return engine.commit(ctx, held, sessionID, required)
}

// commit publishes and applies changes while held owns their session.
func (engine *Engine) commit(
	ctx context.Context, held *scope, session string, changes []txn.Change,
) (err error) {
	root, err := engine.openProjectRoot(held.project, true)
	if err != nil {
		return errors.Wrap(err, "open project root")
	}
	defer func() { _ = root.Close() }()
	id, err := txn.NewID()
	if err != nil {
		return errors.Wrap(err, "identify memory transaction")
	}
	prepared := &preparation{root: root, engine: engine, base: relative(txn.SessionRoot(session))}
	statErr := fault.Check(ctx, "inspect", prepared.base)
	if statErr == nil {
		_, statErr = root.Stat(prepared.base)
	}
	if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return errors.Wrap(statErr, "check memory session")
	}
	if changes, err = prepared.run(changes); err != nil {
		return errors.Join(errors.Wrap(err, "prepare memory transaction"), prepared.undo())
	}
	if len(changes) == 0 {
		return nil
	}
	frame, err := txn.Record{
		ID: id, Project: held.project, Session: session, Existing: statErr == nil, Changes: changes,
	}.Encode()
	if err != nil {
		return errors.Join(errors.Wrap(err, "encode memory transaction"), prepared.undo())
	}
	published, err := engine.publish(ctx, held, frame)
	if !published {
		return errors.Join(errors.Wrap(err, "publish memory transaction"), prepared.undo())
	}
	if err != nil {
		// The journal is visible but may not survive a power loss. Nothing has
		// been applied; the next operation re-publishes it before applying it.
		return memorystorage.NewCommitError(err, memorystorage.CommitOutcomeUncertain)
	}
	if err = engine.apply(ctx, root, changes); err == nil {
		err = engine.retire(ctx, held.journal)
	}
	return memorystorage.NewCommitError(err, memorystorage.CommitOutcomeDurable)
}

// recoverScope finishes every pending transaction of a held scope.
func (engine *Engine) recoverScope(ctx context.Context, held *scope) error {
	if held.journal != "" {
		return engine.recover(ctx, held, held.journal)
	}
	names, err := engine.journals(held.dir)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err = engine.recover(ctx, held, held.dir+"/"+name); err != nil {
			return err
		}
	}
	return nil
}

// recover replays one pending journal. Its durability may be unknown, and a
// failed fsync can make later ones report success without writing anything, so
// the journal is written again before any data file is changed, and replay
// rewrites every byte even where a file already appears complete. A journal that
// can never be applied, or is out of date, must not block its session. No call
// has reported its transaction as finished, because that happens after the
// journal is removed.
func (engine *Engine) recover(ctx context.Context, held *scope, journal string) error {
	frame, err := engine.readJournal(journal)
	if err != nil && !errors.Is(err, errJournalTooLarge) || err == nil && frame == nil {
		return err
	}
	if held.readOnly != nil {
		return errors.Wrap(held.readOnly, "a pending memory transaction needs write access to the storage root")
	}
	if bytes.HasPrefix(frame, []byte(retiredMarker)) {
		// The journal was applied, but marking or removing it may not be durable.
		return errors.Wrap(engine.retire(ctx, journal), "confirm retired memory transaction")
	}
	var record txn.Record
	if err == nil {
		record, err = txn.Decode(frame, held.project)
	}
	if err == nil && path.Base(journal) != sessionKey(record.Session)+journalSuffix {
		err = errors.New("pending memory transaction belongs to another session")
	}
	if err != nil {
		return engine.setAside(ctx, held, journal, err)
	}
	changes, outdated, err := engine.checkPending(held.project, record)
	if err != nil {
		return errors.Wrap(err, "check pending memory transaction")
	}
	if outdated {
		log.Shared.Warn("another program has changed this memory session; its data is kept " +
			"instead of an older unfinished transaction")
		return errors.Wrap(engine.retire(ctx, journal), "discard outdated memory transaction")
	}
	pending := &scope{dir: held.dir, journal: journal}
	if _, err = engine.publish(ctx, pending, frame); err != nil {
		return errors.Wrap(err, "confirm pending memory transaction")
	}
	root, err := engine.openProjectRoot(held.project, true)
	if err != nil {
		return errors.Wrap(err, "open project root")
	}
	defer func() { _ = root.Close() }()
	if err = engine.apply(ctx, root, changes); err != nil {
		return errors.Wrap(err, "apply pending memory transaction")
	}
	return errors.Wrap(engine.retire(ctx, journal), "retire pending memory transaction")
}

// setAside renames a damaged or unknown journal. Its content is kept.
func (engine *Engine) setAside(ctx context.Context, held *scope, journal string, cause error) error {
	id, err := txn.NewID()
	if err != nil {
		return errors.Wrap(err, "identify damaged journal")
	}
	name := strings.TrimSuffix(journal, journalSuffix) + damagedSuffix + id
	if err = engine.root.Rename(journal, name); err != nil {
		return errors.Wrap(err, "set damaged journal aside")
	}
	log.Shared.Warn("memory journal cannot be applied; it was kept and its session continues without it",
		zap.String("file", name), zap.Error(cause))
	return syncAt(ctx, engine.root, held.dir)
}

// readJournal returns a bounded journal frame, or nil when none is pending.
func (engine *Engine) readJournal(journal string) ([]byte, error) {
	file, err := engine.root.Open(journal)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, errors.Wrap(err, "open pending memory transaction")
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Wrap(err, "stat pending memory transaction")
	}
	if info.Size() > maxJournalBytes {
		return nil, errors.WithStack(errJournalTooLarge)
	}
	frame, err := io.ReadAll(io.LimitReader(file, maxJournalBytes))
	return frame, errors.Wrap(err, "read pending memory transaction")
}

// publish durably replaces a scope's journal. Renaming the synced temporary file
// is the commit point: published is true once the journal may be visible, even
// when making its directory entry durable then fails.
func (engine *Engine) publish(ctx context.Context, held *scope, frame []byte) (published bool, err error) {
	temporary := held.journal + ".tmp"
	if err = engine.writeDurable(ctx, temporary, frame); err == nil {
		if err = fault.Check(ctx, "publish", held.journal); err == nil {
			err = errors.Wrap(engine.root.Rename(temporary, held.journal), "rename journal")
		}
	}
	if _, statErr := engine.root.Lstat(held.journal); err != nil && statErr == nil {
		return true, err // A failed rename took effect, or an older copy remains.
	}
	if err != nil {
		if removeErr := engine.root.Remove(temporary); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			err = errors.Join(err, errors.Wrap(removeErr, "remove temporary journal"))
		}
		return false, err
	}
	if err = fault.Check(ctx, "published", held.journal); err != nil {
		return true, err
	}
	for _, directory := range []string{held.dir, controlRoot, "."} {
		if err = syncAt(ctx, engine.root, directory); err != nil {
			return true, err
		}
	}
	return true, nil
}

// writeDurable writes and flushes one new control file.
func (engine *Engine) writeDurable(ctx context.Context, name string, body []byte) error {
	file, err := engine.root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, engine.filePerm)
	if err != nil {
		return errors.Wrap(err, "create journal")
	}
	return finishFile(ctx, file, name, func() error {
		_, writeErr := file.Write(body)
		return errors.Wrap(writeErr, "write journal")
	})
}

// retire durably marks a fully applied journal before removing it, all before
// the session is unlocked. The marker overwrites the journal's start in place, so
// it needs no new directory entry: if the removal is lost in a power failure, the
// journal that reappears is already marked and cannot undo a later change. If
// marking fails, the journal stays visible, and the next operation, in any
// process, has to retire it durably before it can change anything.
func (engine *Engine) retire(ctx context.Context, journal string) error {
	if err := fault.Check(ctx, "retire", journal); err != nil {
		return err
	}
	file, err := engine.root.OpenFile(journal, os.O_WRONLY, 0)
	if err != nil {
		return errors.Wrap(err, "open applied journal")
	}
	if err = finishFile(ctx, file, journal, func() error {
		_, writeErr := file.WriteAt([]byte(retiredMarker), 0)
		return errors.Wrap(writeErr, "mark applied journal")
	}); err != nil {
		return err
	}
	if err = fault.Check(ctx, "remove", journal); err != nil {
		return err
	}
	return errors.Wrap(engine.root.Remove(journal), "remove applied journal")
}

// finishFile runs write, then flushes and closes file, reporting every failure.
func finishFile(ctx context.Context, file *os.File, name string, write func() error) error {
	err := write()
	if err == nil {
		if err = fault.Check(ctx, "sync", name); err == nil {
			err = errors.Wrap(file.Sync(), "sync file")
		}
	}
	return errors.Join(err, errors.Wrap(file.Close(), "close file"))
}

// syncAt flushes a directory's entries below root.
func syncAt(ctx context.Context, root *os.Root, name string) error {
	if err := fault.Check(ctx, "sync-dir", name); err != nil {
		return err
	}
	directory, err := root.Open(name)
	if err != nil {
		return errors.Wrap(err, "open directory to sync")
	}
	return errors.Join(syncDirectory(directory), errors.Wrap(directory.Close(), "close synced directory"))
}

// createRoot creates the storage root and makes new directory entries durable. A
// parent that this process may not open is skipped: it only affects whether a
// brand-new, still empty root survives a power loss.
func createRoot(root string, perm os.FileMode) error {
	absolute, err := filepath.Abs(root)
	if err != nil {
		return errors.Wrap(err, "resolve root")
	}
	parents := []string{}
	for directory := absolute; directory != filepath.Dir(directory); directory = filepath.Dir(directory) {
		if _, err = os.Stat(directory); !errors.Is(err, fs.ErrNotExist) {
			break
		}
		parents = append(parents, filepath.Dir(directory))
	}
	if err = os.MkdirAll(root, perm); err != nil {
		return errors.Wrap(err, "mkdir local storage root")
	}
	for _, parent := range parents {
		directory, openErr := os.Open(parent)
		if errors.Is(openErr, fs.ErrPermission) {
			continue
		}
		if openErr != nil {
			return errors.Wrap(openErr, "open new root's parent")
		}
		if err = errors.Join(syncDirectory(directory), directory.Close()); err != nil {
			return errors.Wrap(err, "sync new root's parent")
		}
	}
	return nil
}

// unlockedEngine is the base of a view whose own session, identified by key, is
// already locked. Reads that include other sessions still settle those first.
type unlockedEngine struct {
	engine *Engine
	key    string
}

var _ memorystorage.Engine = unlockedEngine{}

// Read returns committed content.
func (base unlockedEngine) Read(
	ctx context.Context, project, storagePath string, offset, length int64,
) (string, error) {
	relPath, _, err := normalizePath(storagePath, false)
	if err != nil {
		return "", errors.Wrap(err, "normalize path")
	}
	if offset < 0 || length < -1 {
		return "", errors.New("offset must be >= 0 and length must be >= -1")
	}
	if err = base.engine.settle(ctx, project, storagePath, base.key); err != nil {
		return "", err
	}
	return base.engine.readUnlocked(ctx, project, relPath, offset, length)
}

// Stat returns committed metadata.
func (base unlockedEngine) Stat(
	ctx context.Context, project, storagePath string,
) (memorystorage.FileInfo, error) {
	if err := base.engine.settle(ctx, project, storagePath, base.key); err != nil {
		return memorystorage.FileInfo{}, err
	}
	return base.engine.statUnlocked(project, storagePath)
}

// List returns a committed listing.
func (base unlockedEngine) List(
	ctx context.Context, project, storagePath string, depth, limit int,
) ([]memorystorage.FileInfo, bool, error) {
	if err := base.engine.settleTree(ctx, project, storagePath, base.key); err != nil {
		return nil, false, err
	}
	return base.engine.listUnlocked(ctx, project, storagePath, depth, limit)
}

// Search returns committed matches.
func (base unlockedEngine) Search(
	ctx context.Context, project, query, prefix string, limit int,
) ([]memorystorage.FileChunk, error) {
	if err := base.engine.settleTree(ctx, project, prefix, base.key); err != nil {
		return nil, err
	}
	return base.engine.searchUnlocked(ctx, project, query, prefix, limit)
}

// Write always fails, because a view stages its own mutations.
func (unlockedEngine) Write(context.Context, string, string, string, memorystorage.WriteMode, int64) error {
	return errors.New("transaction base is read-only")
}

// Delete always fails, because a view stages its own mutations.
func (unlockedEngine) Delete(context.Context, string, string, bool) error {
	return errors.New("transaction base is read-only")
}
