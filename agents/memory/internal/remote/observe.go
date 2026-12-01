package remote

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v6/agents/files"
	"github.com/Laisky/go-utils/v6/agents/memory/internal/txn"
)

// compareBytes bounds one response while checking a file's content. A file can be
// larger than the largest response that a client accepts.
const compareBytes = 1 << 20

// observe returns a file's version and whether the file already shows change. It
// must only be trusted if the version differs from the one before the change.
//
// Replaced content must match completely. Appended records have unique
// identities, so one copy is enough: directly after the original content, at the
// end of the file, or anywhere in a short added part. The end also covers a file
// that something else shortened before the records were added.
func (engine *Engine) observe(
	ctx context.Context, project string, change txn.Change,
) (version string, done bool, err error) {
	info, version, err := engine.store.StatVersion(ctx, project, change.Path)
	if err != nil {
		return "", false, errors.Wrap(err, "check changed file")
	}
	if change.Kind == txn.KindDelete || version == "" {
		return version, change.Kind == txn.KindDelete && version == "", nil
	}
	length := int64(len(change.Data))
	if change.Kind == txn.KindWrite {
		if info.SizeBytes != length {
			return version, false, nil
		}
		done, err = engine.matches(ctx, project, change.Path, version, 0, change.Data)
		return version, done, err
	}
	for _, offset := range []int64{change.BaseSize, info.SizeBytes - length} {
		if offset < 0 || offset+length > info.SizeBytes {
			continue
		}
		if done, err = engine.matches(ctx, project, change.Path, version, offset, change.Data); err != nil || done {
			return version, done, err
		}
	}
	if added := info.SizeBytes - change.BaseSize; added < length || added > compareBytes {
		return version, false, nil
	}
	content, ok, err := engine.readAt(ctx, project, change.Path, version, change.BaseSize, -1)
	return version, ok && strings.Contains(content, change.Data), err
}

// matches reports whether data is stored at offset in exactly this file version.
func (engine *Engine) matches(
	ctx context.Context, project, path, version string, offset int64, data string,
) (bool, error) {
	for len(data) > 0 {
		end := min(len(data), compareBytes)
		for end < len(data) && !utf8.RuneStart(data[end]) {
			end--
		}
		content, ok, err := engine.readAt(ctx, project, path, version, offset, int64(end))
		if err != nil || !ok || content != data[:end] {
			return false, err
		}
		data, offset = data[end:], offset+int64(end)
	}
	return true, nil
}

// readAt reads a range of exactly this file version. ok is false if the range
// splits a UTF-8 character, which the server rejects, so it cannot match.
func (engine *Engine) readAt(
	ctx context.Context, project, path, version string, offset, length int64,
) (content string, ok bool, err error) {
	content, live, err := engine.store.ReadVersion(ctx, project, path, offset, length)
	var toolErr *files.ToolError
	if errors.As(err, &toolErr) && toolErr.Code == files.ErrorCodeInvalidOffset {
		return "", false, nil
	}
	if err != nil {
		return "", false, errors.Wrap(err, "read changed file")
	}
	if live != version {
		return "", false, errors.Wrap(files.ErrVersionConflict, "file changed while checking it")
	}
	return content, true, nil
}
