package files

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Laisky/errors/v2"
)

const (
	// maxUnconditionalAttempts bounds how often an unconditional mutation is
	// repeated while other clients change the file or responses are lost.
	maxUnconditionalAttempts = 16
	// mcpTreeDepth and mcpTreeLimit are the largest listing a server accepts.
	mcpTreeDepth = 32
	mcpTreeLimit = 5000
	// versionProbe is deliberately malformed: an enforcing server rejects it
	// while validating arguments, before accessing storage, and an older server
	// ignores the unknown argument of a read.
	versionProbe = "capability-probe"
	// versionProbePath is never created by this package.
	versionProbePath = "/.version-capability-probe"
)

var _ VersionedStorage = (*MCPStorage)(nil)

// VersionOwner implements VersionedStorage.
func (storage *MCPStorage) VersionOwner() Storage { return storage }

// FileSizeLimit returns the configured server limit for one file in bytes, or a
// negative value if there is none.
func (storage *MCPStorage) FileSizeLimit() int64 { return storage.maxFileBytes }

// SupportsVersions implements VersionedStorage with a read-only capability probe.
// The first definite answer is cached for this adapter.
func (storage *MCPStorage) SupportsVersions(ctx context.Context, project string) (bool, error) {
	if err := validateProject(project); err != nil {
		return false, errors.Wrap(err, "validate project")
	}
	if storage.versioned.Load() {
		return true, nil
	}
	if storage.unversioned.Load() {
		return false, nil
	}
	err := storage.callWithRetry(ctx, "file_read", map[string]any{
		mcpArgProject: project, mcpArgPath: versionProbePath,
		mcpArgOffset: int64(0), mcpArgLength: int64(0), mcpArgExpectedVersion: versionProbe,
	}, nil)
	switch {
	case hasToolCode(err, ErrorCodeInvalidArgument):
		storage.versioned.Store(true)
		return true, nil
	case err == nil, hasToolCode(err, ErrorCodeNotFound):
		storage.unversioned.Store(true)
		return false, nil
	default:
		return false, errors.Wrap(err, "probe file version support")
	}
}

// ReadVersion implements VersionedStorage.
func (storage *MCPStorage) ReadVersion(
	ctx context.Context, project, path string, offset, length int64,
) (content, version string, err error) {
	if err = validateFilePath(project, path); err != nil {
		return "", "", err
	}
	var out struct {
		Content string `json:"content"`
		Version string `json:"version"`
	}
	err = storage.callWithRetry(ctx, "file_read", map[string]any{
		mcpArgProject: project, mcpArgPath: path, mcpArgOffset: offset, mcpArgLength: length,
	}, &out)
	if hasToolCode(err, ErrorCodeNotFound) {
		return "", "", nil
	}
	if err != nil {
		return "", "", errors.Wrap(err, "call file_read")
	}
	if out.Version == "" {
		return "", "", errors.WithStack(ErrVersionMissing)
	}
	return out.Content, out.Version, nil
}

// StatVersion implements VersionedStorage.
func (storage *MCPStorage) StatVersion(
	ctx context.Context, project, path string,
) (info FileInfo, version string, err error) {
	if err = validateProject(project); err != nil {
		return FileInfo{}, "", errors.Wrap(err, "validate project")
	}
	if err = validatePath(path, true); err != nil {
		return FileInfo{}, "", errors.Wrap(err, "validate path")
	}
	var out struct {
		Exists    bool   `json:"exists"`
		Type      string `json:"type"`
		Size      int64  `json:"size"`
		UpdatedAt string `json:"updated_at"`
		Version   string `json:"version"`
	}
	if err = storage.callWithRetry(ctx, "file_stat", map[string]any{
		mcpArgProject: project, mcpArgPath: path,
	}, &out); err != nil {
		return FileInfo{}, "", errors.Wrap(err, "call file_stat")
	}
	info = FileInfo{
		Path: path, Exists: out.Exists, Type: FileType(strings.ToUpper(out.Type)),
		SizeBytes: out.Size, UpdatedAt: out.UpdatedAt,
	}
	if !info.Exists || info.Type != FileTypeFile {
		return info, "", nil
	}
	if out.Version == "" {
		return FileInfo{}, "", errors.WithStack(ErrVersionMissing)
	}
	return info, out.Version, nil
}

// WriteVersion implements VersionedStorage. Content must be valid UTF-8, because
// the JSON transport would otherwise silently replace its invalid bytes.
func (storage *MCPStorage) WriteVersion(ctx context.Context,
	project, path, content string, mode WriteMode, offset int64, version string,
) (newVersion string, err error) {
	if err = validateFilePath(project, path); err != nil {
		return "", err
	}
	if err = validateWriteMode(mode); err != nil {
		return "", errors.Wrap(err, "validate write mode")
	}
	if !utf8.ValidString(content) {
		return "", errors.New("versioned MCP content must be valid UTF-8")
	}
	args := map[string]any{
		mcpArgProject: project, mcpArgPath: path, "content": content,
		"content_encoding": "utf-8", "mode": string(mode), mcpArgOffset: offset,
	}
	if version == "" {
		args["create_only"] = true
	} else {
		args[mcpArgExpectedVersion] = version
	}
	var out struct {
		Version string `json:"version"`
	}
	if err = storage.callConditional(ctx, "file_write", args, &out); err != nil {
		return "", errors.Wrap(err, "call file_write")
	}
	if out.Version == "" {
		return "", errors.Join(errors.WithStack(ErrOutcomeUnknown), errors.WithStack(ErrVersionMissing))
	}
	return out.Version, nil
}

// DeleteVersion implements VersionedStorage.
func (storage *MCPStorage) DeleteVersion(ctx context.Context, project, path, version string) error {
	if err := validateFilePath(project, path); err != nil {
		return err
	}
	if version == "" {
		return errors.New("a version is required to delete a file")
	}
	return errors.Wrap(storage.callConditional(ctx, "file_delete", map[string]any{
		mcpArgProject: project, mcpArgPath: path, "recursive": false, mcpArgExpectedVersion: version,
	}, nil), "call file_delete")
}

// callConditional sends a conditional mutation. Repeating one that expects a
// version after a lost acknowledgement cannot apply it twice, because a first
// application changes the version. One that creates a file is not repeated:
// another client could delete the file first, and it would be created again. A
// conflict after a lost acknowledgement is reported as undetermined, because it
// may be caused by this call's own successful attempt. Only a non-retryable error
// with a server code proves that an attempt was not applied.
func (storage *MCPStorage) callConditional(
	ctx context.Context, tool string, args map[string]any, out any,
) error {
	_, repeatable := args[mcpArgExpectedVersion]
	undetermined := false
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			if undetermined {
				return errors.Join(errors.WithStack(ErrOutcomeUnknown), errors.Wrap(err, "storage request context"))
			}
			return errors.Wrap(err, "storage request context")
		}
		err := storage.caller.CallTool(ctx, tool, args, out)
		if err == nil {
			return nil
		}
		var toolErr *ToolError
		known := errors.As(err, &toolErr)
		if known && toolErr.Code != "" && !toolErr.IsRetryable() {
			if undetermined {
				return errors.Join(errors.WithStack(ErrOutcomeUnknown), err)
			}
			return errors.Wrap(err, "call tool")
		}
		undetermined = true
		if !repeatable || !known || !toolErr.IsRetryable() || attempt == len(storage.retryDelays) {
			return errors.Join(errors.WithStack(ErrOutcomeUnknown), err)
		}
		timer := time.NewTimer(storage.retryDelays[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

// writeLatest applies an unconditional write to a server that requires
// conditions, binding it to the version that is current at write time. A definite
// conflict was not applied and is rebound. After an undetermined result, only the
// idempotent modes are repeated.
func (storage *MCPStorage) writeLatest(ctx context.Context,
	project, path, content string, mode WriteMode, offset int64,
) error {
	var err, unknown error // unknown is an earlier attempt that may have been applied.
	for range maxUnconditionalAttempts {
		if errors.Is(err, ErrOutcomeUnknown) {
			unknown = err
		}
		_, version, statErr := storage.StatVersion(ctx, project, path)
		if statErr != nil {
			return errors.Join(unknown, statErr)
		}
		_, err = storage.WriteVersion(ctx, project, path, content, mode, offset, version)
		repeatable := errors.Is(err, ErrVersionConflict) && !errors.Is(err, ErrOutcomeUnknown) ||
			errors.Is(err, ErrOutcomeUnknown) && mode != WriteModeAppend && !errors.Is(err, ErrVersionMissing)
		if err == nil {
			return nil
		}
		if !repeatable {
			return errors.Join(unknown, err)
		}
	}
	return errors.Wrap(errors.Join(unknown, err), "file kept changing concurrently")
}

// deleteLatest applies an unconditional delete to a server that requires
// conditions. Versions protect single files, so a directory is deleted file by file.
func (storage *MCPStorage) deleteLatest(ctx context.Context, project, path string, recursive bool) error {
	info, version, err := storage.StatVersion(ctx, project, path)
	switch {
	case err != nil:
		return err
	case !info.Exists:
		return errors.WithStack(&ToolError{Code: ErrorCodeNotFound, Message: "path not found"})
	case version != "":
		return storage.deleteOnce(ctx, project, path, version)
	case !recursive:
		return errors.WithStack(&ToolError{Code: ErrorCodeNotEmpty, Message: "directory not empty"})
	default:
		return storage.deleteTree(ctx, project, path, map[string]struct{}{})
	}
}

// deleteOnce deletes exactly one version of a file. Deleting a project's file can
// reveal a default that is shared with other projects, so it never continues with
// another version, not even when it cannot tell who removed the first one.
func (storage *MCPStorage) deleteOnce(ctx context.Context, project, path, version string) error {
	var err error
	for range maxUnconditionalAttempts {
		if err = storage.DeleteVersion(ctx, project, path, version); !errors.Is(err, ErrOutcomeUnknown) {
			return err
		}
		info, current, statErr := storage.StatVersion(ctx, project, path)
		if statErr != nil {
			return errors.Join(err, statErr)
		}
		if !info.Exists {
			return nil
		}
		if current != version {
			return err
		}
	}
	return err
}

// deleteTree removes each file below an implicit directory at most once, using
// deleted to remember them. Like a server-side recursive delete, it does not
// remove defaults that it reveals.
func (storage *MCPStorage) deleteTree(
	ctx context.Context, project, path string, deleted map[string]struct{},
) error {
	for {
		entries, more, err := storage.List(ctx, project, path, mcpTreeDepth, mcpTreeLimit)
		if hasToolCode(err, ErrorCodeNotFound) {
			return nil
		}
		if err != nil {
			return errors.Wrap(err, "list directory to delete")
		}
		progress := false
		for _, entry := range entries {
			if _, done := deleted[entry.Path]; done {
				continue
			}
			handled, err := storage.deleteEntry(ctx, project, path, entry, deleted)
			if err != nil {
				return err
			}
			progress = progress || handled
		}
		if !more {
			return nil
		}
		if !progress {
			return errors.New("directory is too large to delete completely")
		}
	}
}

// deleteEntry deletes a listed file. A directory at the depth limit of the listing
// of path is listed separately; path lengths bound that recursion. Other
// directories need no work, because their files are listed as well.
func (storage *MCPStorage) deleteEntry(
	ctx context.Context, project, path string, entry FileInfo, deleted map[string]struct{},
) (handled bool, err error) {
	relative, inside := strings.CutPrefix(entry.Path, path+"/")
	if !inside {
		return false, errors.New("directory listing contains a path outside the directory")
	}
	if entry.Type != FileTypeFile {
		if strings.Count(relative, "/")+1 < mcpTreeDepth {
			return false, nil
		}
		deleted[entry.Path] = struct{}{}
		return true, storage.deleteTree(ctx, project, entry.Path, deleted)
	}
	deleted[entry.Path] = struct{}{}
	err = storage.deleteLatest(ctx, project, entry.Path, false)
	if hasToolCode(err, ErrorCodeNotFound) {
		return true, nil
	}
	return true, errors.Wrap(err, "delete directory entry")
}

// requiresVersions records and reports that the server rejected an unconditional
// mutation. That rejection happens before any storage access.
func (storage *MCPStorage) requiresVersions(err error) bool {
	if !hasToolCode(err, ErrorCodePreconditionRequired) {
		return false
	}
	storage.versioned.Store(true)
	return true
}

// hasToolCode reports whether err contains a tool error with code.
func hasToolCode(err error, code ErrorCode) bool {
	var toolErr *ToolError
	return errors.As(err, &toolErr) && toolErr.Code == code
}

// validateFilePath validates a project and a path that must name a file.
func validateFilePath(project, path string) error {
	if err := validateProject(project); err != nil {
		return errors.Wrap(err, "validate project")
	}
	return errors.Wrap(validatePath(path, false), "validate path")
}
