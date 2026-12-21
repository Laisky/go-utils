// Package atomicfiles adapts server-side atomic FileIO to the memory engine.
package atomicfiles

import (
	"context"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v7/agents/files"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
	"github.com/Laisky/go-utils/v7/agents/memory/storage"
)

// Engine stages memory changes without holding a server lock or database
// transaction. The server validates the snapshot and commits once, atomically.
type Engine struct {
	storage.Engine
	store  files.AtomicStorage
	legacy storage.TransactionalEngine
}

var _ storage.TransactionalEngine = (*Engine)(nil)

// New returns a transactional adapter. Legacy is optional and only used when
// snapshot acquisition definitively reports that atomic batches are unsupported.
func New(store files.AtomicStorage, ordinary storage.Engine, legacy storage.TransactionalEngine) *Engine {
	return &Engine{Engine: ordinary, store: store, legacy: legacy}
}

// TransactionOwner reports the actual owner of the commit operation.
func (e *Engine) TransactionOwner() storage.Engine { return e }

// Transaction runs a callback over the physical snapshot with read-your-writes
// semantics. A stale snapshot is not retried automatically: the callback may
// already have made an external call.
func (e *Engine) Transaction(ctx context.Context, project, session string, fn func(storage.Engine) error) error {
	if err := txn.ValidateSession(session); err != nil {
		return errors.Wrap(err, "validate atomic FileIO session")
	}
	root := txn.SessionRoot(session)
	metadata, err := e.store.SnapshotAtomic(ctx, project, root)
	if errors.Is(err, files.ErrAtomicUnsupported) {
		if e.legacy != nil {
			return errors.Wrap(e.legacy.Transaction(ctx, project, session, fn), "run legacy FileIO transaction")
		}
		return errors.Join(errors.WithStack(storage.ErrTransactionsUnsupported), errors.Wrap(err, "probe atomic FileIO snapshot"))
	}
	if err != nil {
		return errors.Wrap(err, "open physical FileIO snapshot")
	}
	base, err := newSnapshot(e.store, project, root, metadata)
	if err != nil {
		return errors.Wrap(err, "build atomic FileIO snapshot")
	}
	view := txn.NewView(base, txn.Options{Project: project, Session: session, CheckContent: func(content string) error {
		if !utf8.ValidString(content) {
			return errors.New("FileIO content must be valid UTF-8")
		}
		return nil
	}})
	defer view.Close()
	// The server isolates optional writes inside the same database transaction.
	// Committing telemetry later could recreate files after a session deletion.
	if err := fn(view); err != nil {
		return errors.Wrap(err, "run atomic FileIO transaction")
	}
	if err := ctx.Err(); err != nil {
		return errors.Wrap(err, "finish FileIO transaction")
	}
	changes := view.Changes()
	ops := make([]files.AtomicMutation, 0, len(changes))
	for _, change := range changes {
		verb := string(change.Kind)
		if change.Kind == txn.KindWrite {
			verb = "truncate"
		}
		ops = append(ops, files.AtomicMutation{
			Path: change.Path, Operation: verb, Content: change.Data, Optional: change.Optional,
		})
	}
	id, err := txn.NewID()
	if err != nil {
		return errors.Wrap(err, "generate atomic FileIO transaction ID")
	}
	err = e.store.CommitAtomic(ctx, project, root, metadata.Revision, id, ops)
	return errors.Wrap(err, "commit FileIO transaction")
}

type snapshot struct {
	files.AtomicStorage // search remains an optional, committed retrieval hint
	project, root       string
	entries             map[string]files.AtomicFile
	dirs                map[string]struct{}
}

func newSnapshot(store files.AtomicStorage, project, root string, in files.AtomicSnapshot) (*snapshot, error) {
	if in.Revision == "" {
		return nil, errors.New("physical FileIO snapshot is missing its revision")
	}
	s := &snapshot{AtomicStorage: store, project: project, root: root,
		entries: make(map[string]files.AtomicFile, len(in.Files)), dirs: map[string]struct{}{}}
	for _, file := range in.Files {
		if (file.Path != root && !strings.HasPrefix(file.Path, root+"/")) ||
			path.Clean(file.Path) != file.Path || file.Version == "" || file.SizeBytes < 0 {
			return nil, errors.New("invalid physical FileIO snapshot entry")
		}
		if _, exists := s.entries[file.Path]; exists {
			return nil, errors.New("duplicate physical FileIO snapshot entry")
		}
		s.entries[file.Path] = file
		for parent := path.Dir(file.Path); parent != "/" && parent != "."; parent = path.Dir(parent) {
			s.dirs[parent] = struct{}{}
		}
	}
	return s, nil
}

func (s *snapshot) admit(ctx context.Context, project, name string) error {
	if project != s.project || (name != s.root && !strings.HasPrefix(name, s.root+"/") &&
		!strings.HasPrefix(s.root, strings.TrimSuffix(name, "/")+"/")) {
		return errors.New("read outside physical FileIO snapshot")
	}
	return errors.Wrap(ctx.Err(), "read physical FileIO snapshot")
}

func (s *snapshot) Read(ctx context.Context, project, name string, offset, length int64) (string, error) {
	if err := s.admit(ctx, project, name); err != nil {
		return "", err
	}
	file, ok := s.entries[name]
	if !ok {
		return "", nil
	}
	content, version, err := s.ReadVersion(ctx, project, name, offset, length)
	if err != nil {
		return "", errors.Wrap(err, "read physical FileIO snapshot file")
	}
	if version != file.Version {
		return "", errors.WithStack(files.ErrVersionConflict)
	}
	return content, nil
}

func (s *snapshot) Stat(ctx context.Context, project, name string) (files.FileInfo, error) {
	if err := s.admit(ctx, project, name); err != nil {
		return files.FileInfo{}, err
	}
	return s.stat(name), nil
}

func (s *snapshot) stat(name string) files.FileInfo {
	if f, ok := s.entries[name]; ok {
		return files.FileInfo{
			Path: name, Exists: true, Type: files.FileTypeFile, SizeBytes: f.SizeBytes, UpdatedAt: f.UpdatedAt,
		}
	}
	if _, ok := s.dirs[name]; ok {
		return files.FileInfo{Path: name, Exists: true, Type: files.FileTypeDirectory}
	}
	return files.FileInfo{Path: name, Type: files.FileTypeUnknown}
}

func (s *snapshot) List(ctx context.Context, project, name string, depth, limit int) ([]files.FileInfo, bool, error) {
	if err := s.admit(ctx, project, name); err != nil {
		return nil, false, err
	}
	prefix := strings.TrimSuffix(name, "/") + "/"
	entries := make([]files.FileInfo, 0)
	add := func(p string) {
		if rel, ok := strings.CutPrefix(p, prefix); ok && rel != "" && strings.Count(rel, "/") < depth {
			entries = append(entries, s.stat(p))
		}
	}
	for p := range s.entries {
		add(p)
	}
	for p := range s.dirs {
		add(p)
	}
	slices.SortFunc(entries, func(a, b files.FileInfo) int { return strings.Compare(a.Path, b.Path) })
	if len(entries) > limit {
		return entries[:limit], true, nil
	}
	return entries, false, nil
}

func (*snapshot) Write(context.Context, string, string, string, files.WriteMode, int64) error {
	return errors.New("snapshot is read-only")
}

func (*snapshot) Delete(context.Context, string, string, bool) error {
	return errors.New("snapshot is read-only")
}
