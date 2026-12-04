package remote

import (
	"context"
	"unicode/utf8"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v7/agents/files"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
)

// compareBytes bounds one response while checking a file's content. A file can be
// larger than the largest response that a client accepts.
const compareBytes = 1 << 20

// fileState is what a file shows about a change.
type fileState struct {
	version string
	size    int64
	// applied is only meaningful if version differs from the one before the change.
	applied bool
}

// observe compares a file with the expected result of change. A replacement must
// match completely. An append is made on condition of the version that ends at
// BaseSize, so if it was made, its data starts exactly there. Text anywhere else,
// even if it is equal, proves nothing.
func (engine *Engine) observe(ctx context.Context, project string, change txn.Change) (fileState, error) {
	info, version, err := engine.store.StatVersion(ctx, project, change.Path)
	if err != nil {
		return fileState{}, errors.Wrap(err, "check changed file")
	}
	seen := fileState{version: version}
	if version == "" {
		seen.applied = change.Kind == txn.KindDelete
		return seen, nil
	}
	seen.size = info.SizeBytes
	offset, length := int64(0), int64(len(change.Data))
	switch {
	case change.Kind == txn.KindDelete, change.Kind == txn.KindWrite && seen.size != length:
		return seen, nil
	case change.Kind == txn.KindAppend:
		if offset = change.BaseSize; offset+length > seen.size {
			return seen, nil
		}
	}
	seen.applied, err = engine.matches(ctx, project, change.Path, version, offset, change.Data)
	return seen, err
}

// matches reports whether data is stored at offset in exactly this file version.
// The server rejects a range that splits a UTF-8 character, so that cannot match.
func (engine *Engine) matches(
	ctx context.Context, project, path, version string, offset int64, data string,
) (bool, error) {
	for len(data) > 0 {
		end := min(len(data), compareBytes)
		for end < len(data) && !utf8.RuneStart(data[end]) {
			end--
		}
		content, live, err := engine.store.ReadVersion(ctx, project, path, offset, int64(end))
		var toolErr *files.ToolError
		switch {
		case errors.As(err, &toolErr) && toolErr.Code == files.ErrorCodeInvalidOffset:
			return false, nil
		case err != nil:
			return false, errors.Wrap(err, "read changed file")
		case live != version:
			return false, errors.Wrap(files.ErrVersionConflict, "file changed while checking it")
		case content != data[:end]:
			return false, nil
		}
		data, offset = data[end:], offset+int64(end)
	}
	return true, nil
}
