package remote

import (
	"context"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v7/agents/files"
)

// Read returns a byte range; a missing file is empty.
func (engine *Engine) Read(ctx context.Context, project, path string, offset, length int64) (string, error) {
	content, err := engine.store.Read(ctx, project, path, offset, length)
	if isMissing(err) {
		return "", nil
	}
	return content, errors.Wrap(err, "read remote file")
}

// Write applies an unconditional write.
func (engine *Engine) Write(
	ctx context.Context, project, path, content string, mode files.WriteMode, offset int64,
) error {
	return errors.Wrap(engine.store.Write(ctx, project, path, content, mode, offset), "write remote file")
}

// Stat returns metadata, including for missing paths.
func (engine *Engine) Stat(ctx context.Context, project, path string) (files.FileInfo, error) {
	info, err := engine.store.Stat(ctx, project, path)
	return info, errors.Wrap(err, "stat remote file")
}

// List returns a listing; a missing directory is empty.
func (engine *Engine) List(
	ctx context.Context, project, path string, depth, limit int,
) ([]files.FileInfo, bool, error) {
	entries, more, err := engine.store.List(ctx, project, path, depth, limit)
	if isMissing(err) {
		return nil, false, nil
	}
	return entries, more, errors.Wrap(err, "list remote files")
}

// Search returns matching chunks.
func (engine *Engine) Search(
	ctx context.Context, project, query, prefix string, limit int,
) ([]files.FileChunk, error) {
	chunks, err := engine.store.Search(ctx, project, query, prefix, limit)
	return chunks, errors.Wrap(err, "search remote files")
}

// Delete removes a path; a missing path succeeds.
func (engine *Engine) Delete(ctx context.Context, project, path string, recursive bool) error {
	err := engine.store.Delete(ctx, project, path, recursive)
	if isMissing(err) {
		return nil
	}
	return errors.Wrap(err, "delete remote file")
}

// isMissing reports a definite missing-path response.
func isMissing(err error) bool {
	var toolErr *files.ToolError
	return errors.As(err, &toolErr) && toolErr.Code == files.ErrorCodeNotFound
}

// snapshot is a view's base. It keeps the lease alive and records each file's
// version, failing if one changes during the transaction. The view serializes
// calls, so no further locking is needed.
type snapshot struct {
	engine   *Engine
	held     *lease
	versions map[string]string
	err      error
}

var _ files.Storage = (*snapshot)(nil)

// Read returns a byte range from the file version first seen by the snapshot.
func (base *snapshot) Read(ctx context.Context, project, path string, offset, length int64) (string, error) {
	if err := base.admit(ctx); err != nil {
		return "", err
	}
	content, version, err := base.engine.store.ReadVersion(ctx, project, path, offset, length)
	if err != nil {
		return "", errors.Wrap(err, "read remote file")
	}
	return content, base.record(path, version)
}

// Stat returns metadata and records the file's version.
func (base *snapshot) Stat(ctx context.Context, project, path string) (files.FileInfo, error) {
	if err := base.admit(ctx); err != nil {
		return files.FileInfo{}, err
	}
	info, version, err := base.engine.store.StatVersion(ctx, project, path)
	if err != nil {
		return files.FileInfo{}, errors.Wrap(err, "stat remote file")
	}
	return info, base.record(path, version)
}

// List returns a listing while the lease prevents transactions from changing it.
func (base *snapshot) List(
	ctx context.Context, project, path string, depth, limit int,
) ([]files.FileInfo, bool, error) {
	if err := base.admit(ctx); err != nil {
		return nil, false, err
	}
	return base.engine.List(ctx, project, path, depth, limit)
}

// Search returns retrieval hints, which are not part of the snapshot.
func (base *snapshot) Search(
	ctx context.Context, project, query, prefix string, limit int,
) ([]files.FileChunk, error) {
	if err := base.admit(ctx); err != nil {
		return nil, err
	}
	return base.engine.Search(ctx, project, query, prefix, limit)
}

// Write always fails, because a view stages its own mutations.
func (*snapshot) Write(context.Context, string, string, string, files.WriteMode, int64) error {
	return errors.New("transaction base is read-only")
}

// Delete always fails, because a view stages its own mutations.
func (*snapshot) Delete(context.Context, string, string, bool) error {
	return errors.New("transaction base is read-only")
}

// admit renews the lease. Once it is lost, the whole transaction fails.
func (base *snapshot) admit(ctx context.Context) error {
	if base.err == nil {
		base.err = base.engine.renew(ctx, base.held)
	}
	return base.err
}

// record requires every observation of a file to have the same version.
func (base *snapshot) record(path, version string) error {
	if seen, ok := base.versions[path]; ok && seen != version {
		base.err = errors.Wrapf(files.ErrVersionConflict, "%s changed during its transaction", path)
		return base.err
	}
	base.versions[path] = version
	return nil
}
