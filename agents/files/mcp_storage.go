package files

import (
	"context"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Laisky/errors/v2"
)

var projectRegex = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// MCP FileIO tool argument names shared by every file operation.
const (
	mcpArgProject         = "project"
	mcpArgPath            = "path"
	mcpArgOffset          = "offset"
	mcpArgLength          = "length"
	mcpArgExpectedVersion = "expected_version"
)

// MCPStorageConfig controls behavior of MCP-backed storage adapter.
type MCPStorageConfig struct {
	Caller       ToolCaller
	RetryDelays  []time.Duration
	DefaultDepth int
	DefaultLimit int
	// MaxFileBytes is the server's limit for one file. Zero selects the default of
	// a FileIO server, 10,000,000 bytes, and a negative value disables the check.
	// Memory transactions use it to reject a change that the server could not
	// apply after the commit point, so set it if the server uses another limit.
	MaxFileBytes int64
}

// defaultMaxFileBytes is the default file size limit of a FileIO server.
const defaultMaxFileBytes = 10_000_000

// MCPStorage implements Storage by calling MCP FileIO tools.
type MCPStorage struct {
	caller       ToolCaller
	retryDelays  []time.Duration
	defaultDepth int
	defaultLimit int
	maxFileBytes int64

	// versioned and unversioned cache what the server has definitely shown about
	// file versions; neither is set until then. See mcp_versioned.go.
	versioned   atomic.Bool
	unversioned atomic.Bool
}

// NewMCPStorage creates a Storage adapter backed by MCP FileIO tools.
func NewMCPStorage(conf MCPStorageConfig) (*MCPStorage, error) {
	if conf.Caller == nil {
		return nil, errors.Errorf("caller is required")
	}

	retryDelays := conf.RetryDelays
	if len(retryDelays) == 0 {
		retryDelays = []time.Duration{200 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second}
	}

	defaultDepth := conf.DefaultDepth
	if defaultDepth <= 0 {
		defaultDepth = 1
	}

	defaultLimit := conf.DefaultLimit
	if defaultLimit <= 0 {
		defaultLimit = 50
	}

	maxFileBytes := conf.MaxFileBytes
	if maxFileBytes == 0 {
		maxFileBytes = defaultMaxFileBytes
	}

	return &MCPStorage{
		caller:       conf.Caller,
		maxFileBytes: maxFileBytes,
		retryDelays:  retryDelays,
		defaultDepth: min(defaultDepth, 32),
		defaultLimit: min(defaultLimit, 5000),
	}, nil
}

// NewMCPStorageFromConfig creates MCP storage using direct endpoint/apikey config.
//
// The endpoint is validated by NewMCPClient (https required, no URL userinfo)
// before the bootstrap request, and the default redirect-restricted HTTP
// client is used. For a cleartext local-development endpoint, build the client
// with NewMCPClient and MCPClientConfig.AllowInsecureHTTP, then wrap it with
// NewMCPStorage instead.
func NewMCPStorageFromConfig(ctx context.Context, endpoint, apiKey string) (*MCPStorage, error) {
	client, err := NewMCPClient(MCPClientConfig{
		Endpoint: endpoint,
		APIKey:   apiKey,
	})
	if err != nil {
		return nil, errors.Wrap(err, "new mcp client")
	}

	storage, err := NewMCPStorage(MCPStorageConfig{Caller: client})
	if err != nil {
		return nil, errors.Wrap(err, "new mcp storage")
	}

	if _, err = storage.Stat(ctx, "bootstrap", ""); err != nil {
		var tErr *ToolError
		if errors.As(err, &tErr) {
			if tErr.Code == ErrorCodeInvalidPath || tErr.Code == ErrorCodeNotFound {
				return storage, nil
			}
		}
	}

	return storage, nil
}

// Read reads content from file path with optional byte range.
func (storage *MCPStorage) Read(ctx context.Context, project, path string, offset, length int64) (string, error) {
	var out struct {
		Content string `json:"content"`
	}
	err := storage.readFile(ctx, project, path, offset, length, &out)
	if err != nil {
		return "", errors.Wrap(err, "read file")
	}
	return out.Content, nil
}

// readFile validates and calls the shared read operation with the caller's response shape.
func (storage *MCPStorage) readFile(ctx context.Context, project, path string, offset, length int64, out any) error {
	if err := validateFilePath(project, path); err != nil {
		return errors.Wrap(err, "validate file read target")
	}
	return errors.Wrap(storage.callWithRetry(ctx, "file_read", map[string]any{
		mcpArgProject: project, mcpArgPath: path, mcpArgOffset: offset, mcpArgLength: length,
	}, out), "call file_read")
}

// Write writes content to file using selected write mode and offset.
//
// It is unconditional. Servers that require a precondition for every mutation
// are detected from their rejection, after which each write is bound to the
// version that is current when it is sent. Use VersionedStorage to protect a
// read-modify-write sequence. An append whose acknowledgement was lost returns
// ErrOutcomeUnknown on such servers. It is never repeated blindly, and finding the
// same text in the file is no proof, because another client may have written it.
func (storage *MCPStorage) Write(ctx context.Context,
	project, path, content string, mode WriteMode, offset int64) error {
	if err := validateProject(project); err != nil {
		return errors.Wrap(err, "validate project")
	}
	if err := validatePath(path, false); err != nil {
		return errors.Wrap(err, "validate path")
	}
	if err := validateWriteMode(mode); err != nil {
		return errors.Wrap(err, "validate write mode")
	}

	if storage.versioned.Load() {
		return storage.writeLatest(ctx, project, path, content, mode, offset)
	}
	err := storage.callWithRetry(ctx, "file_write", map[string]any{
		mcpArgProject:      project,
		mcpArgPath:         path,
		"content":          content,
		"content_encoding": "utf-8",
		"mode":             string(mode),
		mcpArgOffset:       offset,
	}, nil)
	if storage.requiresVersions(err) {
		return storage.writeLatest(ctx, project, path, content, mode, offset)
	}

	return errors.Wrap(err, "call file_write")
}

// mcpStatResponse is shared by ordinary and versioned stat results.
type mcpStatResponse = struct {
	Exists    bool   `json:"exists"`
	Type      string `json:"type"`
	Size      int64  `json:"size"`
	UpdatedAt string `json:"updated_at"`
}

// Stat checks metadata and existence for target path.
func (storage *MCPStorage) Stat(ctx context.Context, project, path string) (FileInfo, error) {
	var out mcpStatResponse
	if err := storage.statFile(ctx, project, path, &out); err != nil {
		return FileInfo{}, errors.Wrap(err, "stat file")
	}
	return statFileInfo(path, out), nil
}

// statFile validates and calls the shared stat operation with the caller's response shape.
func (storage *MCPStorage) statFile(ctx context.Context, project, path string, out any) error {
	if err := validateProject(project); err != nil {
		return errors.Wrap(err, "validate project")
	}
	if err := validatePath(path, true); err != nil {
		return errors.Wrap(err, "validate path")
	}
	return errors.Wrap(storage.callWithRetry(ctx, "file_stat", map[string]any{
		mcpArgProject: project, mcpArgPath: path,
	}, out), "call file_stat")
}

// statFileInfo maps the server metadata to the public file shape.
func statFileInfo(path string, out mcpStatResponse) FileInfo {
	return FileInfo{
		Path: path, Exists: out.Exists, Type: FileType(strings.ToUpper(out.Type)),
		SizeBytes: out.Size, UpdatedAt: out.UpdatedAt,
	}
}

// List lists file entries under path with depth and limit control.
func (storage *MCPStorage) List(ctx context.Context,
	project, path string, depth, limit int) (entries []FileInfo, hasMore bool, err error) {
	if err = validateProject(project); err != nil {
		return nil, false, errors.Wrap(err, "validate project")
	}
	if err = validatePath(path, true); err != nil {
		return nil, false, errors.Wrap(err, "validate path")
	}

	if depth < 0 {
		depth = storage.defaultDepth
	}
	if limit <= 0 {
		limit = storage.defaultLimit
	}
	depth = min(depth, 32)
	limit = min(limit, 5000)

	var out struct {
		Entries []struct {
			Path      string `json:"path"`
			Type      string `json:"type"`
			Size      int64  `json:"size"`
			UpdatedAt string `json:"updated_at"`
		} `json:"entries"`
		HasMore bool `json:"has_more"`
	}
	if err = storage.callWithRetry(ctx, "file_list", map[string]any{
		mcpArgProject: project,
		mcpArgPath:    path,
		"depth":       depth,
		"limit":       limit,
	}, &out); err != nil {
		return nil, false, errors.Wrap(err, "call file_list")
	}

	if len(out.Entries) > limit {
		return nil, false, errors.New("MCP listing exceeds requested entry limit")
	}
	infos := make([]FileInfo, 0, len(out.Entries))
	for _, entry := range out.Entries {
		infos = append(infos, FileInfo{
			Path:      entry.Path,
			Exists:    true,
			Type:      FileType(strings.ToUpper(entry.Type)),
			SizeBytes: entry.Size,
			UpdatedAt: entry.UpdatedAt,
		})
	}

	return infos, out.HasMore, nil
}

// Search searches indexed chunks under project with optional path prefix.
func (storage *MCPStorage) Search(ctx context.Context,
	project, query, pathPrefix string, limit int) ([]FileChunk, error) {
	if err := validateProject(project); err != nil {
		return nil, errors.Wrap(err, "validate project")
	}
	if strings.TrimSpace(query) == "" {
		return nil, errors.Errorf("query is required")
	}
	if err := validatePath(pathPrefix, true); err != nil {
		return nil, errors.Wrap(err, "validate path prefix")
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}

	var out struct {
		Chunks []struct {
			FilePath     string  `json:"file_path"`
			StartBytes   int64   `json:"file_seek_start_bytes"`
			EndBytes     int64   `json:"file_seek_end_bytes"`
			ChunkContent string  `json:"chunk_content"`
			Score        float64 `json:"score"`
		} `json:"chunks"`
	}
	if err := storage.callWithRetry(ctx, "file_search", map[string]any{
		mcpArgProject: project,
		"query":       query,
		"path_prefix": pathPrefix,
		"limit":       limit,
	}, &out); err != nil {
		return nil, errors.Wrap(err, "call file_search")
	}

	chunks := make([]FileChunk, 0, len(out.Chunks))
	for _, chunk := range out.Chunks {
		chunks = append(chunks, FileChunk{
			FilePath:   chunk.FilePath,
			StartBytes: chunk.StartBytes,
			EndBytes:   chunk.EndBytes,
			Content:    chunk.ChunkContent,
			Score:      chunk.Score,
		})
	}

	return chunks, nil
}

// Delete deletes file or directory subtree. On servers that require a
// precondition for every mutation, each file is deleted at most once, at the
// version first seen. A file that changes meanwhile is kept and reported with
// ErrVersionConflict, or ErrOutcomeUnknown after a lost acknowledgement, because
// the file now visible at its path may be another one, such as a shared default.
// Deleting a subtree is not atomic, so an error can leave files behind.
func (storage *MCPStorage) Delete(ctx context.Context, project, path string, recursive bool) error {
	if err := validateProject(project); err != nil {
		return errors.Wrap(err, "validate project")
	}
	if err := validatePath(path, false); err != nil {
		return errors.Wrap(err, "validate path")
	}

	if storage.versioned.Load() {
		return storage.deleteLatest(ctx, project, path, recursive)
	}
	err := storage.callWithRetry(ctx, "file_delete", map[string]any{
		mcpArgProject: project,
		mcpArgPath:    path,
		"recursive":   recursive,
	}, nil)
	if storage.requiresVersions(err) {
		return storage.deleteLatest(ctx, project, path, recursive)
	}

	return errors.Wrap(err, "call file_delete")
}

// callWithRetry retries retryable storage calls with exponential-like delay.
func (storage *MCPStorage) callWithRetry(ctx context.Context, toolName string, args any, out any) error {
	var err error
	for idx := 0; idx <= len(storage.retryDelays); idx++ {
		if err := ctx.Err(); err != nil {
			return errors.Wrap(err, "storage request context")
		}
		err = storage.caller.CallTool(ctx, toolName, args, out)
		if err == nil {
			return errors.Wrap(ctx.Err(), "storage response context")
		}

		var tErr *ToolError
		if !errors.As(err, &tErr) || !tErr.IsRetryable() || idx == len(storage.retryDelays) {
			return errors.Wrap(err, "call tool")
		}

		select {
		case <-ctx.Done():
			return errors.Wrap(ctx.Err(), "context done before retry")
		case <-time.After(storage.retryDelays[idx]):
		}
	}

	return errors.Wrap(err, "call tool retries exhausted")
}

// validateProject validates project identifier against MCP spec.
func validateProject(project string) error {
	if !projectRegex.MatchString(project) {
		return errors.Errorf("invalid project `%s`", project)
	}

	return nil
}

// validatePath validates path according to MCP FileIO path constraints.
func validatePath(path string, allowRoot bool) error {
	if path == "" {
		if allowRoot {
			return nil
		}
		return errors.Errorf("path cannot be empty")
	}

	if path == "/" {
		if allowRoot {
			return nil
		}
		return errors.Errorf("root slash path is not allowed")
	}

	if !strings.HasPrefix(path, "/") {
		return errors.Errorf("path must start with `/`")
	}
	if strings.HasSuffix(path, "/") {
		return errors.Errorf("path cannot end with `/`")
	}
	if strings.Contains(path, "//") {
		return errors.Errorf("path cannot contain `//`")
	}
	if strings.Contains(path, "/./") || strings.HasPrefix(path, "/./") || strings.HasSuffix(path, "/.") {
		return errors.Errorf("path cannot contain `.` segment")
	}
	if strings.Contains(path, "/../") || strings.HasPrefix(path, "/../") || strings.HasSuffix(path, "/..") {
		return errors.Errorf("path cannot contain `..` segment")
	}
	if strings.ContainsAny(path, " \t\n\r") {
		return errors.Errorf("path cannot contain spaces or control chars")
	}
	// Security: reject every control character (rune < 0x20) and DEL (0x7f).
	// The check above only covers a few whitespace runes, leaving NUL and other
	// control bytes through; a NUL can truncate the path in C-based syscalls and
	// CR/LF can enable injection in downstream protocols/logs. This guarantees
	// the path contains only printable characters.
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return errors.Errorf("path cannot contain control characters")
		}
	}
	if len(path) > 512 {
		return errors.Errorf("path too long")
	}

	return nil
}

// validateWriteMode validates available write modes.
func validateWriteMode(mode WriteMode) error {
	switch mode {
	case WriteModeAppend, WriteModeOverwrite, WriteModeTruncate:
		return nil
	default:
		return errors.Errorf("invalid write mode `%s`", mode)
	}
}
