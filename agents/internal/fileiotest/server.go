// Package fileiotest provides an in-memory FileIO MCP server for tests.
//
// A versioned server mirrors the deployed protocol: every mutation requires
// expected_version or create_only, tokens are "incarnation:revision", a missing
// directory listing and a missing file read return NOT_FOUND, and a conditional
// operation on a missing file returns VERSION_CONFLICT. Arguments and results
// cross a real JSON boundary, so invalid UTF-8 is altered as it is in transit.
// It is evidence about the client, not about a deployment's durability.
package fileiotest

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v7/agents/files"
)

const (
	toolRead   = "file_read"
	toolWrite  = "file_write"
	toolDelete = "file_delete"
	keyExists  = "exists"
	keySize    = "size"
	keyType    = "type"
)

var versionPattern = regexp.MustCompile(`^[0-9a-f]{32}:[1-9][0-9]{0,18}$`)

// Call describes one tool invocation offered to a Fault hook.
type Call struct {
	Tool    string
	Project string
	Path    string
	Mode    string
	Content string
	// Applied is false before the tool runs and true after it succeeded.
	Applied bool
}

// Server is a concurrency-safe in-memory FileIO server implementing files.ToolCaller.
type Server struct {
	// Unversioned emulates a server predating the version protocol: it ignores
	// preconditions and reports no versions.
	Unversioned bool
	// MaxPayload bounds one write's content in bytes; zero is unlimited.
	MaxPayload int
	// Fault, when set, runs before and after each successful tool. A returned
	// error replaces the response, so an error after application is a lost
	// acknowledgement. It runs without the server lock and may call back in.
	Fault func(ctx context.Context, call Call) error

	mu          sync.Mutex
	files       map[string]*storedFile
	calls       map[string]int
	incarnation int
}

type storedFile struct {
	content  string
	identity string
	revision int64
	updated  time.Time
}

type arguments struct {
	Project         string  `json:"project"`
	Path            string  `json:"path"`
	Content         string  `json:"content"`
	Encoding        string  `json:"content_encoding"`
	Mode            string  `json:"mode"`
	Offset          int64   `json:"offset"`
	Length          *int64  `json:"length"`
	Depth           int     `json:"depth"`
	Limit           int     `json:"limit"`
	Recursive       bool    `json:"recursive"`
	Query           string  `json:"query"`
	PathPrefix      string  `json:"path_prefix"`
	ExpectedVersion *string `json:"expected_version"`
	CreateOnly      bool    `json:"create_only"`
}

var _ files.ToolCaller = (*Server)(nil)

// New creates an empty versioned server.
func New() *Server {
	return &Server{files: map[string]*storedFile{}, calls: map[string]int{}}
}

// Calls returns how many times tool was invoked, including rejected calls.
func (s *Server) Calls(tool string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[tool]
}

// Snapshot returns a copy of every file in project whose path has prefix.
func (s *Server) Snapshot(project, prefix string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	for key, file := range s.files {
		owner, filePath, _ := strings.Cut(key, "\x00")
		if owner == project && strings.HasPrefix(filePath, prefix) {
			out[filePath] = file.content
		}
	}
	return out
}

// CallTool implements files.ToolCaller over a JSON argument and result boundary.
func (s *Server) CallTool(ctx context.Context, tool string, args, out any) error {
	if err := ctx.Err(); err != nil {
		return errors.Wrap(err, "fixture context")
	}
	encoded, err := json.Marshal(args)
	if err != nil {
		return errors.Wrap(err, "marshal fixture arguments")
	}
	var in arguments
	if err = json.Unmarshal(encoded, &in); err != nil {
		return errors.Wrap(err, "decode fixture arguments")
	}
	call := Call{Tool: tool, Project: in.Project, Path: in.Path, Mode: in.Mode, Content: in.Content}
	s.mu.Lock()
	s.calls[tool]++
	s.mu.Unlock()
	if s.Fault != nil {
		if err = s.Fault(ctx, call); err != nil {
			return err
		}
	}
	result, err := s.execute(tool, in)
	if err != nil {
		return err
	}
	if s.Fault != nil {
		call.Applied = true
		if err = s.Fault(ctx, call); err != nil {
			return err
		}
	}
	if out == nil {
		return nil
	}
	if encoded, err = json.Marshal(result); err != nil {
		return errors.Wrap(err, "marshal fixture result")
	}
	return errors.Wrap(json.Unmarshal(encoded, out), "decode fixture result")
}

// execute validates preconditions and runs one tool atomically.
func (s *Server) execute(tool string, in arguments) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.Unversioned {
		if err := checkPreconditions(tool, in); err != nil {
			return nil, err
		}
	} else {
		in.ExpectedVersion, in.CreateOnly = nil, false
	}
	switch tool {
	case toolRead:
		return s.read(in)
	case toolWrite:
		return s.write(in)
	case "file_stat":
		return s.stat(in), nil
	case "file_list":
		return s.list(in)
	case toolDelete:
		return s.remove(in)
	case "file_snapshot_atomic":
		return nil, &files.ToolError{Code: "TOOL_NOT_FOUND", Message: "this fixture implements legacy FileIO"}
	case "file_search":
		return s.search(in), nil
	default:
		return nil, errors.Errorf("unexpected fixture tool %s", tool)
	}
}

// checkPreconditions applies the server's argument gate before any storage access.
func checkPreconditions(tool string, in arguments) error {
	if in.ExpectedVersion != nil && !versionPattern.MatchString(*in.ExpectedVersion) {
		return reject("INVALID_ARGUMENT", "expected_version must be an opaque file version")
	}
	if in.CreateOnly && (in.ExpectedVersion != nil || tool != toolWrite) {
		return reject("INVALID_ARGUMENT", "invalid create_only")
	}
	mutation := tool == toolDelete || tool == toolWrite
	if mutation && in.ExpectedVersion == nil && !in.CreateOnly {
		return reject("PRECONDITION_REQUIRED", "a mutation precondition is required")
	}
	return nil
}

// checkVersion compares the live file with the caller's condition.
func (s *Server) checkVersion(in arguments) error {
	actual := ""
	if file := s.files[key(in.Project, in.Path)]; file != nil {
		actual = file.version()
	}
	if (in.ExpectedVersion != nil && actual != *in.ExpectedVersion) || (in.CreateOnly && actual != "") {
		return reject("VERSION_CONFLICT", "file version changed")
	}
	return nil
}

// read returns a byte range and the version of the same snapshot.
func (s *Server) read(in arguments) (any, error) {
	if err := s.checkVersion(in); err != nil {
		return nil, err
	}
	file := s.files[key(in.Project, in.Path)]
	if file == nil {
		if s.isDirectory(in.Project, in.Path) {
			return nil, reject("IS_DIRECTORY", "path is a directory")
		}
		return nil, reject("NOT_FOUND", "file not found")
	}
	if in.Offset < 0 {
		return nil, reject("INVALID_OFFSET", "offset must be >= 0")
	}
	result := map[string]any{"content": "", "content_encoding": "utf-8"}
	s.addVersion(result, file)
	size := int64(len(file.content))
	if in.Offset < size {
		end := size
		if in.Length != nil && *in.Length >= 0 && *in.Length < size-in.Offset {
			end = in.Offset + *in.Length
		}
		if !utf8.RuneStart(file.content[in.Offset]) || (end < size && !utf8.RuneStart(file.content[end])) {
			return nil, reject("INVALID_OFFSET", "read range splits a code point")
		}
		result["content"] = file.content[in.Offset:end]
	}
	return result, nil
}

// write applies one conditional mutation and returns the committed version.
func (s *Server) write(in arguments) (any, error) {
	if s.MaxPayload > 0 && len(in.Content) > s.MaxPayload {
		return nil, reject("PAYLOAD_TOO_LARGE", "payload too large")
	}
	if err := s.checkVersion(in); err != nil {
		return nil, err
	}
	if s.isDirectory(in.Project, in.Path) {
		return nil, reject("IS_DIRECTORY", "path has descendant files")
	}
	for parent := parentOf(in.Path); parent != ""; parent = parentOf(parent) {
		if s.files[key(in.Project, parent)] != nil {
			return nil, reject("NOT_DIRECTORY", "parent path is a file")
		}
	}
	file := s.files[key(in.Project, in.Path)]
	before := ""
	if file != nil {
		before = file.content
	}
	var body string
	switch in.Mode {
	case "APPEND", "":
		body = before + in.Content
	case "TRUNCATE":
		body = in.Content
	case "OVERWRITE":
		if in.Offset < 0 || in.Offset > int64(len(before)) {
			return nil, reject("INVALID_OFFSET", "offset beyond eof")
		}
		body = before[:in.Offset] + in.Content
		if len(body) < len(before) {
			body += before[len(body):]
		}
	default:
		return nil, reject("INVALID_OFFSET", "invalid write mode")
	}
	if !utf8.ValidString(body) {
		return nil, reject("INVALID_CONTENT", "write would produce invalid UTF-8")
	}
	if file == nil {
		s.incarnation++
		file = &storedFile{identity: fmt.Sprintf("%032x", s.incarnation)}
		s.files[key(in.Project, in.Path)] = file
	}
	file.content, file.updated = body, time.Now().UTC()
	file.revision++
	result := map[string]any{"bytes_written": len(in.Content)}
	s.addVersion(result, file)
	return result, nil
}

// stat reports a file, an implicit directory, or a missing path.
func (s *Server) stat(in arguments) any {
	if file := s.files[key(in.Project, in.Path)]; file != nil {
		result := map[string]any{keyExists: true, keyType: "FILE", keySize: len(file.content),
			"updated_at": file.updated.Format(time.RFC3339Nano)}
		s.addVersion(result, file)
		return result
	}
	if in.Path == "" || s.isDirectory(in.Project, in.Path) {
		return map[string]any{keyExists: true, keyType: "DIRECTORY", keySize: 0}
	}
	return map[string]any{keyExists: false, keyType: "", keySize: 0}
}

// list returns sorted files and implicit directories, or NOT_FOUND when empty.
func (s *Server) list(in arguments) (any, error) {
	root := strings.TrimSuffix(in.Path, "/")
	entries := map[string]map[string]any{}
	for fileKey, file := range s.files {
		project, filePath, _ := strings.Cut(fileKey, "\x00")
		if project != in.Project || !strings.HasPrefix(filePath, root+"/") {
			continue
		}
		segments := strings.Split(strings.TrimPrefix(filePath, root+"/"), "/")
		for i := 1; i <= min(in.Depth, len(segments)); i++ {
			entryPath := root + "/" + strings.Join(segments[:i], "/")
			if i < len(segments) {
				entries[entryPath] = map[string]any{"path": entryPath, keyType: "DIRECTORY", keySize: 0}
				continue
			}
			entries[entryPath] = map[string]any{"path": entryPath, keyType: "FILE", keySize: len(file.content),
				"updated_at": file.updated.Format(time.RFC3339Nano)}
		}
	}
	if len(entries) == 0 && root != "" {
		return nil, reject("NOT_FOUND", "path not found")
	}
	paths := make([]string, 0, len(entries))
	for entryPath := range entries {
		paths = append(paths, entryPath)
	}
	sort.Strings(paths)
	more := in.Limit > 0 && len(paths) > in.Limit
	if more {
		paths = paths[:in.Limit]
	}
	rows := make([]map[string]any, 0, len(paths))
	for _, entryPath := range paths {
		rows = append(rows, entries[entryPath])
	}
	return map[string]any{"entries": rows, "has_more": more}, nil
}

// remove deletes one file; only an unversioned server accepts a subtree.
func (s *Server) remove(in arguments) (any, error) {
	if err := s.checkVersion(in); err != nil {
		return nil, err
	}
	if s.files[key(in.Project, in.Path)] != nil {
		delete(s.files, key(in.Project, in.Path))
		return map[string]any{"deleted_count": 1}, nil
	}
	if !s.isDirectory(in.Project, in.Path) {
		return nil, reject("NOT_FOUND", "path not found")
	}
	if !in.Recursive {
		return nil, reject("NOT_EMPTY", "directory not empty")
	}
	deleted := 0
	for fileKey := range s.files {
		if strings.HasPrefix(fileKey, key(in.Project, in.Path)+"/") {
			delete(s.files, fileKey)
			deleted++
		}
	}
	return map[string]any{"deleted_count": deleted}, nil
}

// search returns one whole-file chunk per file containing the query.
func (s *Server) search(in arguments) any {
	chunks := []map[string]any{}
	for fileKey, file := range s.files {
		project, filePath, _ := strings.Cut(fileKey, "\x00")
		matches := strings.HasPrefix(filePath, in.PathPrefix) && strings.Contains(file.content, in.Query)
		if project == in.Project && matches {
			chunks = append(chunks, map[string]any{"file_path": filePath, "chunk_content": file.content})
		}
	}
	sort.Slice(chunks, func(i, j int) bool {
		return fmt.Sprint(chunks[i]["file_path"]) < fmt.Sprint(chunks[j]["file_path"])
	})
	if in.Limit > 0 && len(chunks) > in.Limit {
		chunks = chunks[:in.Limit]
	}
	return map[string]any{"chunks": chunks}
}

// addVersion attaches the live token unless emulating an older server.
func (s *Server) addVersion(result map[string]any, file *storedFile) {
	if !s.Unversioned {
		result["version"] = file.version()
	}
}

// isDirectory reports whether path is an implicit parent of a stored file.
func (s *Server) isDirectory(project, path string) bool {
	for fileKey := range s.files {
		if strings.HasPrefix(fileKey, key(project, path)+"/") {
			return true
		}
	}
	return false
}

// version returns the opaque incarnation and revision token.
func (file *storedFile) version() string {
	return fmt.Sprintf("%s:%d", file.identity, file.revision)
}

// key combines a project and a path without ambiguity.
func key(project, path string) string { return project + "\x00" + path }

// parentOf returns the parent path, or an empty string at the project root.
func parentOf(path string) string {
	return path[:max(0, strings.LastIndex(path, "/"))]
}

// reject returns a definite, non-retryable tool rejection.
func reject(code files.ErrorCode, message string) error {
	return errors.WithStack(&files.ToolError{Code: code, Message: message})
}

// LostAcknowledgement is a retryable tool error whose outcome is unknown.
func LostAcknowledgement() error {
	return errors.WithStack(&files.ToolError{
		Code: files.ErrorCodeSearchBackendError, Message: "injected internal error", Retryable: true,
	})
}
