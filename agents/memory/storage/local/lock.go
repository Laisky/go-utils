package local

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	stdErrors "errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/Laisky/zap"

	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
	memorystorage "github.com/Laisky/go-utils/v7/agents/memory/storage"
	"github.com/Laisky/go-utils/v7/log"
)

// errLocksUnsupported marks a failure to lock because locks do not exist here.
var errLocksUnsupported = errors.New("file locks are not supported here")

const (
	// controlRoot holds locks and journals. "@" is not valid in a project name,
	// so it cannot collide with stored data.
	controlRoot = "@memory-txn"
	// memoryNamespace is the directory whose children are sessions.
	memoryNamespace = "memory"
	journalSuffix   = ".journal"
	defaultLockWait = 30 * time.Second
	minLockPoll     = time.Millisecond
	maxLockPoll     = 25 * time.Millisecond
)

// scope is held while one session, or a whole project, is exclusively owned.
type scope struct {
	project string
	dir     string // Control directory of the project.
	journal string // Journal of the owned session; empty for a whole project.
	locks   []*os.File
	// readOnly explains why no lock could be created. Such a scope permits only
	// reads, and cannot finish a pending transaction.
	readOnly error
}

// sessionKey maps a session to a portable file name. Names that can share one
// directory also share one lock: it ignores case, for case-insensitive
// filesystems, and trailing dots and spaces, which Windows removes.
func sessionKey(session string) string {
	sum := sha256.Sum256([]byte(strings.TrimRight(strings.ToLower(session), ". ")))
	return hex.EncodeToString(sum[:])
}

// scopeOf returns the session that owns a path, or whether the path contains
// every session. Paths outside the memory namespace need no coordination.
func scopeOf(storagePath string) (session string, whole bool) {
	_, normalized, err := normalizePath(storagePath, true)
	if err != nil {
		return "", false
	}
	// On Windows, a backslash also separates path elements.
	normalized = path.Clean(filepath.ToSlash(normalized))
	segments := strings.Split(strings.TrimPrefix(normalized, "/"), "/")
	switch {
	case normalized == "/":
		return "", true
	case !strings.EqualFold(segments[0], memoryNamespace):
		return "", false
	case len(segments) == 1:
		return "", true
	default:
		return segments[1], false
	}
}

// lockScope exclusively locks the session with a key, or the whole project if the
// key is empty. Sessions share the project lock, so different sessions run
// concurrently. Waiting is bounded by ctx and the engine's lock wait. The caller
// must release the scope. Lock files are never removed, because removal could
// split owners.
func (engine *Engine) lockScope(ctx context.Context, project, key string) (held *scope, err error) {
	if err = validateProject(project); err != nil {
		return nil, errors.Wrap(err, "validate project")
	}
	held = &scope{project: project, dir: controlRoot + "/" + project}
	names := []string{held.dir + "/project.lock"}
	if key != "" {
		base := held.dir + "/" + key
		held.journal = base + journalSuffix
		names = append(names, base+".lock")
	}
	defer func() {
		if err != nil {
			held.release()
			held = nil
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, engine.lockWait)
	defer cancel()
	if err = engine.root.MkdirAll(held.dir, engine.dirPerm); err != nil {
		if !isWriteDenied(err) {
			return held, errors.Join(errors.WithStack(txn.ErrCannotStart),
				errors.Wrap(err, "create memory transaction directory"))
		}
		held.readOnly = err
	}
	for index, name := range names {
		exclusive := index == len(names)-1
		if err = engine.lockFile(ctx, held, name, exclusive); err != nil {
			if errors.Is(err, errLocksUnsupported) {
				// This is safe while a journal is pending. If files change without
				// locks, recovery finds that the journal is out of date.
				err = errors.Join(errors.WithStack(memorystorage.ErrTransactionsUnsupported), err)
			}
			return held, err
		}
	}
	return held, nil
}

// lockFile opens and locks one file, keeping it in held. Without write access it
// locks an existing file read-only; if none exists, no writer has ever used it.
func (engine *Engine) lockFile(ctx context.Context, held *scope, name string, exclusive bool) error {
	file, err := engine.root.OpenFile(name, os.O_RDWR|os.O_CREATE, engine.filePerm)
	if err != nil && (isWriteDenied(err) || held.readOnly != nil) {
		if held.readOnly == nil {
			held.readOnly = err
		}
		if file, err = engine.root.Open(name); errors.Is(err, fs.ErrNotExist) {
			return nil
		}
	}
	if err != nil {
		return errors.Join(errors.WithStack(txn.ErrCannotStart), errors.Wrap(err, "open memory lock file"))
	}
	held.locks = append(held.locks, file)
	for wait := minLockPoll; ; wait = min(2*wait, maxLockPoll) {
		if err = ctx.Err(); err != nil {
			return errors.Wrap(err, "wait for memory lock")
		}
		locked, lockErr := engine.tryLock(file, exclusive)
		if errors.Is(lockErr, stdErrors.ErrUnsupported) {
			return errors.Join(errors.WithStack(errLocksUnsupported), errors.Wrap(lockErr, "try memory lock"))
		}
		if lockErr != nil {
			return errors.Wrap(lockErr, "try memory lock")
		}
		if locked {
			return nil
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

// release drops the locks in reverse order. Closing a file always ends its lock,
// so a failure here cannot leave the scope owned.
func (held *scope) release() {
	for index := len(held.locks) - 1; index >= 0; index-- {
		_ = unlock(held.locks[index])
		_ = held.locks[index].Close()
	}
	held.locks = nil
}

// isWriteDenied reports an error from a location this process cannot modify.
func isWriteDenied(err error) bool {
	return errors.Is(err, fs.ErrPermission) || isReadOnly(err)
}

// isProject reports whether project is a valid name.
func isProject(project string) bool { return validateProject(project) == nil }

// lockMutation coordinates one ordinary Write or Delete with transactions. It
// first completes any pending journal, so a later replay cannot undo the caller's
// change. The returned function must be called after the mutation.
func (engine *Engine) lockMutation(ctx context.Context, project, storagePath string) (func(), error) {
	session, whole := scopeOf(storagePath)
	// The caller itself reports an invalid project name.
	if coordinated := session != "" || whole; !coordinated || !isProject(project) {
		return func() {}, nil
	}
	key := ""
	if session != "" {
		key = sessionKey(session)
	}
	held, err := engine.lockScope(ctx, project, key)
	if errors.Is(err, memorystorage.ErrTransactionsUnsupported) {
		return func() {}, nil // Transactions cannot run here either.
	}
	if err != nil {
		return nil, errors.Wrap(err, "coordinate memory storage write")
	}
	if err = engine.recoverScope(ctx, held); err != nil {
		held.release()
		return nil, err
	}
	return held.release, nil
}

// settle completes a committed but unapplied transaction before one path is
// read. Without one, which is the normal case, it only checks a name. A
// transaction passes the key of its own session, which it has locked and
// recovered already. Waiting for another session cannot deadlock: its journal
// exists only while its owner commits, and an owner that commits no longer waits
// for anyone. If a transaction cannot be found or completed, the read returns what
// is stored, as in earlier versions.
func (engine *Engine) settle(ctx context.Context, project, storagePath, own string) error {
	session, _ := scopeOf(storagePath)
	if session == "" || !isProject(project) || sessionKey(session) == own {
		return nil
	}
	key := sessionKey(session)
	_, err := engine.root.Lstat(controlRoot + "/" + project + "/" + key + journalSuffix)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		log.Shared.Debug("memory is read without checking for a pending transaction", zap.Error(err))
		return nil
	}
	return engine.settleKey(ctx, project, key)
}

// settleTree is settle for a read of everything below a path, which can include
// every session of the project.
func (engine *Engine) settleTree(ctx context.Context, project, storagePath, own string) error {
	if _, whole := scopeOf(storagePath); !whole || !isProject(project) {
		return engine.settle(ctx, project, storagePath, own)
	}
	names, err := engine.journals(controlRoot + "/" + project)
	if err != nil {
		log.Shared.Debug("memory is read without checking for pending transactions", zap.Error(err))
		return nil
	}
	for _, name := range names {
		if key := strings.TrimSuffix(name, journalSuffix); key != own {
			if err = engine.settleKey(ctx, project, key); err != nil {
				return err
			}
		}
	}
	return nil
}

// settleKey locks one session and completes its pending transaction if possible.
func (engine *Engine) settleKey(ctx context.Context, project, key string) error {
	held, err := engine.lockScope(ctx, project, key)
	if err == nil {
		err = engine.recoverScope(ctx, held)
		held.release()
	}
	if err != nil && ctx.Err() == nil {
		log.Shared.Debug("memory is read before its pending transaction is applied", zap.Error(err))
		return nil
	}
	return errors.Wrap(err, "coordinate memory storage read")
}

// journals returns the names of the journals in a project's control directory.
func (engine *Engine) journals(dir string) ([]string, error) {
	entries, err := fs.ReadDir(engine.root.FS(), dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, errors.Wrap(err, "list pending memory transactions")
	}
	names := []string{}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), journalSuffix) {
			names = append(names, entry.Name())
		}
	}
	return names, nil
}
