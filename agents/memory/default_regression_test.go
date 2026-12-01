package memory

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v6/agents/files"
	"github.com/Laisky/go-utils/v6/agents/internal/fileiotest"
	storageengine "github.com/Laisky/go-utils/v6/agents/memory/storage"
	"github.com/Laisky/go-utils/v6/agents/memory/storage/local"
)

const regressionSecret = "TOP-SECRET-PLAINTEXT"

// regressionTurn returns a turn with the given user text.
func regressionTurn(turn, text string) AfterTurnInput {
	in := recoveryInput(turn)
	in.InputItems[0].Content[0].Text = text
	return in
}

// regressionRecall recalls memory for a new turn.
func regressionRecall(ctx context.Context, engine *StandardEngine) (BeforeTurnOutput, error) {
	return engine.BeforeTurn(ctx, BeforeTurnInput{
		Project: recoveryProject, SessionID: recoverySession, TurnID: "recall",
		CurrentInput: regressionTurn("recall", "hi").InputItems,
	})
}

// sealedStorage is the part of a storage engine that a sealing wrapper replaces.
type sealedStorage interface {
	Read(ctx context.Context, project, path string, offset, length int64) (string, error)
	Write(ctx context.Context, project, path, content string, mode files.WriteMode, offset int64) error
}

// sealWrite encodes content before base stores it, standing in for encryption.
func sealWrite(ctx context.Context, base sealedStorage,
	project, path, content string, mode files.WriteMode, offset int64,
) error {
	return base.Write(ctx, project, path, hex.EncodeToString([]byte(content)), mode, 2*offset)
}

// sealRead decodes content that base stored.
func sealRead(
	ctx context.Context, base sealedStorage, project, path string, offset, length int64,
) (string, error) {
	if length > 0 {
		length *= 2
	}
	body, err := base.Read(ctx, project, path, 2*offset, length)
	if err != nil {
		return "", errors.WithStack(err)
	}
	plain, err := hex.DecodeString(body)
	return string(plain), errors.WithStack(err)
}

// sealedLocal and sealedMCP are applications' existing storage wrappers. They
// embed a backend, so they also promote its new transactional methods.
type sealedLocal struct{ *local.Engine }

// Write seals content.
func (s sealedLocal) Write(ctx context.Context, project, path, content string, mode files.WriteMode, offset int64) error {
	return sealWrite(ctx, s.Engine, project, path, content, mode, offset)
}

// Read unseals content.
func (s sealedLocal) Read(ctx context.Context, project, path string, offset, length int64) (string, error) {
	return sealRead(ctx, s.Engine, project, path, offset, length)
}

// sealedMCP seals content above the MCP adapter.
type sealedMCP struct{ *files.MCPStorage }

// Write seals content.
func (s sealedMCP) Write(ctx context.Context, project, path, content string, mode files.WriteMode, offset int64) error {
	return sealWrite(ctx, s.MCPStorage, project, path, content, mode, offset)
}

// Read unseals content.
func (s sealedMCP) Read(ctx context.Context, project, path string, offset, length int64) (string, error) {
	return sealRead(ctx, s.MCPStorage, project, path, offset, length)
}

// TestEmbeddingWrappersAreNotBypassed never uses capabilities that a wrapper only
// promotes. They would skip its Read and Write, store plaintext, and no longer
// find data that the wrapper stored before the upgrade.
func TestEmbeddingWrappersAreNotBypassed(t *testing.T) {
	root, server := t.TempDir(), fileiotest.New()
	base, err := local.NewEngine(local.Config{RootDir: root})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, base.Close()) })
	store, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: server})
	require.NoError(t, err)
	for name, wrapper := range map[string]storageengine.Engine{
		"local": sealedLocal{base}, "local pointer": &sealedLocal{base}, "mcp": sealedMCP{store},
	} {
		t.Run(name, func(t *testing.T) {
			turn := strings.ReplaceAll(name, " ", "-")
			// Hiding every promoted method reproduces the previous release.
			old, err := NewEngine(struct{ storageengine.Engine }{wrapper}, recoveryConfig())
			require.NoError(t, err)
			engine, err := NewEngine(wrapper, recoveryConfig())
			require.NoError(t, err)
			empty, err := engine.BeforeTurn(t.Context(), BeforeTurnInput{
				Project: recoveryProject, SessionID: "empty-" + turn, TurnID: "first",
				CurrentInput: regressionTurn("first", "hi").InputItems,
			})
			require.NoError(t, err, "the first recall of a new session must work")
			require.Empty(t, empty.RecallFactIDs)
			require.NoError(t, old.AfterTurn(t.Context(), regressionTurn("old-"+turn, regressionSecret)))
			out, err := regressionRecall(t.Context(), engine)
			require.NoError(t, err)
			require.Contains(t, out.RecallFactIDs, "old-"+turn, "data stored before the upgrade is still recalled")
			require.NoError(t, engine.AfterTurn(t.Context(), regressionTurn(turn, regressionSecret)))
		})
	}
	require.NoError(t, filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		body, err := os.ReadFile(name)
		require.NotContains(t, string(body), regressionSecret, name)
		return err
	}))
	for path, body := range server.Snapshot(recoveryProject, "/") {
		require.NotContains(t, body, regressionSecret, path)
	}
}

// uncomparableStorage cannot be compared with ==, which would panic.
type uncomparableStorage struct {
	*local.Engine
	_ []int
}

// TestOwnershipOfUncomparableStorage does not panic and keeps the wrapper.
func TestOwnershipOfUncomparableStorage(t *testing.T) {
	base, err := local.NewEngine(local.Config{RootDir: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, base.Close()) })
	engine, err := NewEngine(uncomparableStorage{Engine: base}, recoveryConfig())
	require.NoError(t, err)
	require.IsType(t, ordinaryStorage{}, engine.storage)
	require.False(t, isOwner(nil, nil))
}

// TestOversizedTurnDoesNotBlockSession rejects a turn before the commit point if
// the server could not apply it. Its compressed journal alone would be accepted.
func TestOversizedTurnDoesNotBlockSession(t *testing.T) {
	server := fileiotest.New()
	server.MaxPayload = 2_000_000
	require.NoError(t, newFastMCP(t, server).AfterTurn(t.Context(), regressionTurn("one", "hello")))
	// About 2.4 MB of tool output that compresses to a few kilobytes.
	big := regressionTurn("big", strings.Repeat("ERROR: build step failed, retrying\n", 70_000))
	err := newFastMCP(t, server).AfterTurn(t.Context(), big)
	var toolErr *files.ToolError
	require.ErrorAs(t, err, &toolErr)
	require.Equal(t, files.ErrorCodePayloadTooLarge, toolErr.Code)
	_, published := storageengine.PublishedCommit(err)
	require.False(t, published)
	_, err = regressionRecall(t.Context(), newFastMCP(t, server))
	require.NoError(t, err)
	require.NoError(t, newFastMCP(t, server).AfterTurn(t.Context(), regressionTurn("two", "small")))
}

// TestFullLogDoesNotBlockSession covers the server's limit for one file. A known
// limit is checked before the commit point. With a wrong setting, making the file
// smaller with an ordinary write lets the pending commit finish.
func TestFullLogDoesNotBlockSession(t *testing.T) {
	for _, configured := range []bool{true, false} {
		ctx, server := t.Context(), fileiotest.New()
		require.NoError(t, newFastMCP(t, server).AfterTurn(ctx, regressionTurn("one", "hello")))
		logPath := legacyLogPath(recoverySession)
		limit := len(server.Snapshot(recoveryProject, logPath)[logPath]) + 10
		server.Fault = func(_ context.Context, call fileiotest.Call) error {
			size := len(server.Snapshot(recoveryProject, logPath)[logPath]) + len(call.Content)
			if call.Tool == "file_write" && !call.Applied && call.Path == logPath && call.Mode == "APPEND" && size > limit {
				return &files.ToolError{Code: files.ErrorCodePayloadTooLarge, Message: "file exceeds max size"}
			}
			return nil
		}
		conf := files.MCPStorageConfig{Caller: server}
		if configured {
			conf.MaxFileBytes = int64(limit)
		}
		store, err := files.NewMCPStorage(conf)
		require.NoError(t, err)
		engine, err := NewEngine(store, recoveryConfig())
		require.NoError(t, err)
		err = engine.AfterTurn(ctx, regressionTurn("two", "hello again"))
		_, published := storageengine.PublishedCommit(err)
		if configured {
			require.ErrorIs(t, err, files.ErrStorageBudgetExceeded)
			require.False(t, published)
		} else {
			require.True(t, published)
			_, err = regressionRecall(ctx, newFastMCP(t, server))
			require.Error(t, err)
			require.NoError(t, store.Write(ctx, recoveryProject, logPath, "", files.WriteModeTruncate, 0))
		}
		_, err = regressionRecall(ctx, newFastMCP(t, server))
		require.NoError(t, err)
	}
}

// newLoopbackCaller connects the real MCP client, including its response limit, to
// server over loopback JSON-RPC.
func newLoopbackCaller(t *testing.T, server *fileiotest.Server) files.ToolCaller {
	t.Helper()
	listener := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID     int64  `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || json.Unmarshal(body, &request) != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		result := map[string]any{}
		if request.Method != "initialize" {
			var out json.RawMessage
			text := ""
			callErr := server.CallTool(r.Context(), request.Params.Name, request.Params.Arguments, &out)
			if callErr == nil {
				text = string(out)
			} else {
				toolErr := &files.ToolError{Message: "internal error", Retryable: true}
				_ = errors.As(callErr, &toolErr)
				encoded, marshalErr := json.Marshal(toolErr)
				if marshalErr != nil {
					http.Error(w, "marshal", http.StatusInternalServerError)
					return
				}
				text = string(encoded)
			}
			result = map[string]any{"isError": callErr != nil, "content": []map[string]any{{"type": "text", "text": text}}}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "session")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": result})
	}))
	t.Cleanup(listener.Close)
	client, err := files.NewMCPClient(files.MCPClientConfig{
		Endpoint: listener.URL, APIKey: "synthetic-test-key", AllowInsecureHTTP: true,
	})
	require.NoError(t, err)
	return client
}

// TestLargeLogLostResponseDoesNotBlockSession resolves a lost append response for
// a log that is larger than the largest response the real client accepts.
func TestLargeLogLostResponseDoesNotBlockSession(t *testing.T) {
	server := fileiotest.New()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	engine := newFastMCP(t, newLoopbackCaller(t, server))
	require.NoError(t, engine.AfterTurn(ctx, regressionTurn("one", "hello")))
	logPath := legacyLogPath(recoverySession)
	seed, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: server})
	require.NoError(t, err)
	require.NoError(t, seed.Write(ctx, recoveryProject, logPath,
		strings.Repeat(strings.Repeat("x", 999)+"\n", 9_000), files.WriteModeAppend, 0))
	var mu sync.Mutex
	lost := false
	server.Fault = func(_ context.Context, call fileiotest.Call) error {
		mu.Lock()
		defer mu.Unlock()
		if !lost && call.Applied && call.Tool == "file_write" && call.Path == logPath {
			lost = true
			return fileiotest.LostAcknowledgement()
		}
		return nil
	}
	require.NoError(t, engine.AfterTurn(ctx, regressionTurn("two", "lost")))
	mu.Lock()
	require.True(t, lost)
	mu.Unlock()
	_, err = regressionRecall(ctx, newFastMCP(t, newLoopbackCaller(t, server)))
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(server.Snapshot(recoveryProject, logPath)[logPath], `"id":"two-in-0"`))
}

// TestServerDowngradeNeverFallsBack makes a server stop returning versions after
// they were detected. No unprotected write may follow, in an existing session, a
// new session or on a new day, and retrying the turn stores its event once.
func TestServerDowngradeNeverFallsBack(t *testing.T) {
	for _, scenario := range []string{"existing", "new session", "new day"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, server, day := t.Context(), fileiotest.New(), recoveryTime
			conf := recoveryConfig()
			conf.TimeNow = func() time.Time { return day }
			store, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: server})
			require.NoError(t, err)
			engine, err := NewEngine(store, conf)
			require.NoError(t, err)
			first, second := recoveryInput("one"), recoveryInput("two")
			switch scenario {
			case "new session":
				first.SessionID = "other"
			case "new day":
				day = day.Add(-24 * time.Hour)
			}
			require.NoError(t, engine.AfterTurn(ctx, first))
			day = recoveryTime
			before := server.Snapshot(recoveryProject, "/memory/")
			server.Unversioned = true
			require.Error(t, engine.AfterTurn(ctx, second))
			require.Equal(t, before, server.Snapshot(recoveryProject, "/memory/"))

			server.Unversioned = false
			// The older server may have replaced the lease without checking it, so
			// a new client waits until that lease has expired.
			require.NoError(t, newFastMCP(t, server).AfterTurn(ctx, second))
			shard := rawLogShardPath(recoverySession, recoveryTime)
			require.Equal(t, 1, strings.Count(server.Snapshot(recoveryProject, shard)[shard], `"id":"two-in-0"`))
		})
	}
}

// TestReadOnlyRootWithoutIndexCanBeRecalled tolerates that a rebuilt index cannot
// be stored, as in previous releases.
func TestReadOnlyRootWithoutIndexCanBeRecalled(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a real permission failure as a nonroot user")
	}
	root := t.TempDir()
	seed, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
	require.NoError(t, err)
	require.NoError(t, seed.AfterTurn(t.Context(), recoveryInput("one")))
	require.NoError(t, os.Remove(filepath.Join(root, recoveryProject, filepath.FromSlash(activeFactsIndexPath(recoverySession)))))
	var names []string
	require.NoError(t, filepath.WalkDir(root, func(name string, _ fs.DirEntry, err error) error {
		names = append(names, name)
		return err
	}))
	t.Cleanup(func() {
		for _, name := range names {
			_ = os.Chmod(name, 0o700)
		}
	})
	for index := len(names) - 1; index >= 0; index-- {
		require.NoError(t, os.Chmod(names[index], 0o500))
	}
	engine, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
	require.NoError(t, err)
	out, err := regressionRecall(t.Context(), engine)
	require.NoError(t, err)
	require.Equal(t, []string{"one"}, out.RecallFactIDs)
}
