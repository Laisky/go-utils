package files_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v7/agents/files"
	"github.com/Laisky/go-utils/v7/agents/internal/fileiotest"
)

// newVersionedStorage connects the real adapter to a version-enforcing server.
func newVersionedStorage(t *testing.T) (*files.MCPStorage, *fileiotest.Server) {
	t.Helper()
	server := fileiotest.New()
	storage, err := files.NewMCPStorage(files.MCPStorageConfig{
		Caller: server, RetryDelays: []time.Duration{time.Millisecond, time.Millisecond},
	})
	require.NoError(t, err)
	return storage, server
}

// TestMCPVersionedServerMutations requires every existing Storage mutation to
// work against a server that rejects unconditional mutations, as deployed
// FileIO has done since its mandatory-precondition release.
func TestMCPVersionedServerMutations(t *testing.T) {
	ctx := context.Background()
	storage, server := newVersionedStorage(t)
	require.NoError(t, storage.Write(ctx, "demo", "/dir/a.txt", "one", files.WriteModeTruncate, 0))
	require.NoError(t, storage.Write(ctx, "demo", "/dir/a.txt", "-two", files.WriteModeAppend, 0))
	require.NoError(t, storage.Write(ctx, "demo", "/dir/a.txt", "ONE", files.WriteModeOverwrite, 0))
	require.NoError(t, storage.Write(ctx, "demo", "/dir/sub/b.txt", "new", files.WriteModeAppend, 0))
	require.Equal(t, map[string]string{"/dir/a.txt": "ONE-two", "/dir/sub/b.txt": "new"}, server.Snapshot("demo", "/"))

	var toolErr *files.ToolError
	require.ErrorAs(t, storage.Delete(ctx, "demo", "/dir", false), &toolErr)
	require.Equal(t, files.ErrorCodeNotEmpty, toolErr.Code)
	require.ErrorAs(t, storage.Delete(ctx, "demo", "/missing", false), &toolErr)
	require.Equal(t, files.ErrorCodeNotFound, toolErr.Code)
	require.NoError(t, storage.Delete(ctx, "demo", "/dir/a.txt", false))
	require.Equal(t, map[string]string{"/dir/sub/b.txt": "new"}, server.Snapshot("demo", "/"))
	require.NoError(t, storage.Delete(ctx, "demo", "/dir", true))
	require.Empty(t, server.Snapshot("demo", "/"))
}

// TestMCPUnversionedServerTraffic pins the historical requests sent to servers
// without version enforcement: no probe, no extra calls and no new arguments.
func TestMCPUnversionedServerTraffic(t *testing.T) {
	ctx := context.Background()
	storage, server := newVersionedStorage(t)
	server.Unversioned = true
	require.NoError(t, storage.Write(ctx, "demo", "/dir/a.txt", "one", files.WriteModeAppend, 0))
	require.NoError(t, storage.Write(ctx, "demo", "/dir/b.txt", "two", files.WriteModeTruncate, 0))
	require.NoError(t, storage.Delete(ctx, "demo", "/dir", true))
	require.Empty(t, server.Snapshot("demo", "/"))
	require.Equal(t, 2, server.Calls("file_write"))
	require.Equal(t, 1, server.Calls("file_delete"))
	require.Zero(t, server.Calls("file_stat")+server.Calls("file_read")+server.Calls("file_list"))

	supported, err := storage.SupportsVersions(ctx, "demo")
	require.NoError(t, err)
	require.False(t, supported)
	require.Empty(t, server.Snapshot("demo", "/"), "the probe must not store anything")
	_, err = storage.WriteVersion(ctx, "demo", "/new", "x", files.WriteModeTruncate, 0, "")
	require.ErrorIs(t, err, files.ErrVersionMissing)
	require.ErrorIs(t, err, files.ErrOutcomeUnknown, "an older server ignores the condition and may have applied it")
}

// TestMCPVersionProbe requires a definite, read-only and cached answer, and an
// error rather than a guess while the server is unavailable.
func TestMCPVersionProbe(t *testing.T) {
	ctx := context.Background()
	storage, server := newVersionedStorage(t)
	server.Fault = func(context.Context, fileiotest.Call) error { return fileiotest.LostAcknowledgement() }
	_, err := storage.SupportsVersions(ctx, "demo")
	require.Error(t, err)
	server.Fault = nil
	before := server.Calls("file_read")
	for range 2 {
		supported, err := storage.SupportsVersions(ctx, "demo")
		require.NoError(t, err)
		require.True(t, supported)
	}
	require.Equal(t, before+1, server.Calls("file_read"))
	require.Empty(t, server.Snapshot("demo", "/"))
}

// TestMCPVersionedLostAcknowledgement loses the response of an applied request.
// An append is never repeated and its result stays unknown. A replacement may be
// repeated and leaves the requested content. A delete removes only its file.
func TestMCPVersionedLostAcknowledgement(t *testing.T) {
	ctx := context.Background()
	for _, tool := range []string{"append", "truncate", "delete"} {
		t.Run(tool, func(t *testing.T) {
			storage, server := newVersionedStorage(t)
			require.NoError(t, storage.Write(ctx, "demo", "/a", "base\n", files.WriteModeTruncate, 0))
			lost := false
			server.Fault = func(_ context.Context, call fileiotest.Call) error {
				if call.Applied && !lost && (call.Tool == "file_write" || call.Tool == "file_delete") {
					lost = true
					return fileiotest.LostAcknowledgement()
				}
				return nil
			}
			switch tool {
			case "append":
				// The text alone cannot prove who wrote it, so the result stays unknown.
				require.ErrorIs(t, storage.Write(ctx, "demo", "/a", "line\n", files.WriteModeAppend, 0), files.ErrOutcomeUnknown)
				require.Equal(t, map[string]string{"/a": "base\nline\n"}, server.Snapshot("demo", "/"))
			case "truncate":
				require.NoError(t, storage.Write(ctx, "demo", "/a", "new", files.WriteModeTruncate, 0))
				require.Equal(t, map[string]string{"/a": "new"}, server.Snapshot("demo", "/"))
			case "delete":
				require.NoError(t, storage.Delete(ctx, "demo", "/a", false))
				require.Empty(t, server.Snapshot("demo", "/"))
			}
			require.True(t, lost, "the fault must fire")
		})
	}

	t.Run("append hidden by another client", func(t *testing.T) {
		storage, server := newVersionedStorage(t)
		other, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: server})
		require.NoError(t, err)
		require.NoError(t, storage.Write(ctx, "demo", "/a", "base\n", files.WriteModeTruncate, 0))
		lost := false
		server.Fault = func(ctx context.Context, call fileiotest.Call) error {
			if call.Tool == "file_write" && !call.Applied && !lost {
				lost = true
				if err := other.Write(ctx, "demo", "/a", "other\n", files.WriteModeAppend, 0); err != nil {
					return err
				}
				return fileiotest.LostAcknowledgement()
			}
			return nil
		}
		err = storage.Write(ctx, "demo", "/a", "line\n", files.WriteModeAppend, 0)
		require.ErrorIs(t, err, files.ErrOutcomeUnknown)
		require.Equal(t, map[string]string{"/a": "base\nother\n"}, server.Snapshot("demo", "/"))
	})
}

// TestMCPVersionedConcurrentAppends requires unconditional appends by separate
// clients to all be kept while the server rejects stale versions.
func TestMCPVersionedConcurrentAppends(t *testing.T) {
	server := fileiotest.New()
	errs := make(chan error, 8)
	for range cap(errs) {
		storage, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: server})
		require.NoError(t, err)
		go func() { errs <- storage.Write(t.Context(), "demo", "/a", "x", files.WriteModeAppend, 0) }()
	}
	for range cap(errs) {
		require.NoError(t, <-errs)
	}
	require.Equal(t, map[string]string{"/a": "xxxxxxxx"}, server.Snapshot("demo", "/"))
}

// TestMCPVersionedOperations checks conditional semantics and error classes.
func TestMCPVersionedOperations(t *testing.T) {
	ctx := context.Background()
	storage, server := newVersionedStorage(t)
	content, version, err := storage.ReadVersion(ctx, "demo", "/a", 0, -1)
	require.NoError(t, err)
	require.Empty(t, content+version)
	first, err := storage.WriteVersion(ctx, "demo", "/a", "one", files.WriteModeTruncate, 0, "")
	require.NoError(t, err)
	_, err = storage.WriteVersion(ctx, "demo", "/a", "again", files.WriteModeTruncate, 0, "")
	require.ErrorIs(t, err, files.ErrVersionConflict)
	require.NotErrorIs(t, err, files.ErrOutcomeUnknown)
	second, err := storage.WriteVersion(ctx, "demo", "/a", "two", files.WriteModeTruncate, 0, first)
	require.NoError(t, err)
	require.ErrorIs(t, storage.DeleteVersion(ctx, "demo", "/a", first), files.ErrVersionConflict)
	content, version, err = storage.ReadVersion(ctx, "demo", "/a", 1, 1)
	require.NoError(t, err)
	require.Equal(t, []string{"w", second}, []string{content, version})
	info, version, err := storage.StatVersion(ctx, "demo", "/a")
	require.NoError(t, err)
	require.Equal(t, second, version)
	require.Equal(t, int64(3), info.SizeBytes)
	_, err = storage.WriteVersion(ctx, "demo", "/a", "\xff", files.WriteModeTruncate, 0, second)
	require.ErrorContains(t, err, "UTF-8")
	require.Error(t, storage.DeleteVersion(ctx, "demo", "/a", ""))
	require.NoError(t, storage.DeleteVersion(ctx, "demo", "/a", second))
	require.Empty(t, server.Snapshot("demo", "/"))
}

// TestMCPIdenticalAppendIsNotProof drops one client's append while another client
// appends the same text. That text does not prove that the first append succeeded.
func TestMCPIdenticalAppendIsNotProof(t *testing.T) {
	ctx := context.Background()
	ours, server := newVersionedStorage(t)
	other, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: server})
	require.NoError(t, err)
	require.NoError(t, ours.Write(ctx, "demo", "/log", "start\n", files.WriteModeAppend, 0))
	require.NoError(t, other.Write(ctx, "demo", "/warmup", "x", files.WriteModeAppend, 0))
	dropped := false
	server.Fault = func(ctx context.Context, call fileiotest.Call) error {
		if dropped || call.Applied || call.Tool != "file_write" || call.Content != "tick\n" {
			return nil
		}
		dropped = true
		if err := other.Write(ctx, "demo", "/log", "tick\n", files.WriteModeAppend, 0); err != nil {
			return errors.Wrap(err, "append from another client")
		}
		return fileiotest.LostAcknowledgement()
	}
	require.ErrorIs(t, ours.Write(ctx, "demo", "/log", "tick\n", files.WriteModeAppend, 0), files.ErrOutcomeUnknown)
	require.Equal(t, "start\ntick\n", server.Snapshot("demo", "/log")["/log"])
}

// overlayCaller adds the deployed server's shared "@DEFAULT" layer: a project
// shows each default file unless it has its own file at the same path.
type overlayCaller struct {
	server *fileiotest.Server
	// lose drops the response of the next successful delete.
	lose *bool
}

// CallTool resolves the visible layer before forwarding a call.
func (caller overlayCaller) CallTool(ctx context.Context, tool string, args, out any) error {
	encoded, err := json.Marshal(args)
	if err != nil {
		return errors.Wrap(err, "marshal overlay arguments")
	}
	in := map[string]any{}
	if err = json.Unmarshal(encoded, &in); err != nil {
		return errors.Wrap(err, "decode overlay arguments")
	}
	project, _ := in["project"].(string)
	path, _ := in["path"].(string)
	visible := caller.server.Snapshot("@DEFAULT", "/")
	own := caller.server.Snapshot(project, "/")
	if tool == "file_list" {
		rows := []map[string]any{}
		for name := range visible {
			if _, hidden := own[name]; !hidden && strings.HasPrefix(name, path+"/") {
				rows = append(rows, map[string]any{"path": name, "type": "FILE"})
			}
		}
		for name := range own {
			if strings.HasPrefix(name, path+"/") {
				rows = append(rows, map[string]any{"path": name, "type": "FILE"})
			}
		}
		if len(rows) == 0 {
			return &files.ToolError{Code: files.ErrorCodeNotFound, Message: "path not found"}
		}
		listing, err := json.Marshal(map[string]any{"entries": rows})
		if err != nil {
			return errors.Wrap(err, "marshal overlay listing")
		}
		return errors.Wrap(json.Unmarshal(listing, out), "decode overlay listing")
	}
	_, inherited := visible[path]
	if _, owned := own[path]; inherited && !owned {
		in["project"] = "@DEFAULT"
	}
	if err = caller.server.CallTool(ctx, tool, in, out); err != nil {
		return err
	}
	if tool == "file_delete" && *caller.lose {
		*caller.lose = false
		return fileiotest.LostAcknowledgement()
	}
	return nil
}

// TestMCPDeleteKeepsSharedDefaults deletes a project's file that hides a default
// shared with other projects. Deleting it reveals the default, which one call
// must not delete as well, even if a response is lost.
func TestMCPDeleteKeepsSharedDefaults(t *testing.T) {
	ctx := context.Background()
	for _, target := range []string{"/skills", "/skills/a.md"} {
		for _, lose := range []bool{false, true} {
			server := fileiotest.New()
			for _, project := range []string{"@DEFAULT", "demo"} {
				require.NoError(t, server.CallTool(ctx, "file_write", map[string]any{
					"project": project, "path": "/skills/a.md", "content": project, "mode": "TRUNCATE", "create_only": true,
				}, nil))
			}
			storage, err := files.NewMCPStorage(files.MCPStorageConfig{
				Caller: overlayCaller{server: server, lose: &lose}, RetryDelays: []time.Duration{time.Millisecond},
			})
			require.NoError(t, err)
			expectUnknown := lose
			err = storage.Delete(ctx, "demo", target, target == "/skills")
			require.Equal(t, expectUnknown, errors.Is(err, files.ErrOutcomeUnknown), "%v", err)
			require.Equal(t, expectUnknown, err != nil)
			require.Empty(t, server.Snapshot("demo", "/"))
			require.Equal(t, map[string]string{"/skills/a.md": "@DEFAULT"}, server.Snapshot("@DEFAULT", "/"))
		}
	}
}

// TestMCPDeleteKeepsConcurrentChange does not delete a newer version of a file.
func TestMCPDeleteKeepsConcurrentChange(t *testing.T) {
	ctx := context.Background()
	storage, server := newVersionedStorage(t)
	other, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: server})
	require.NoError(t, err)
	require.NoError(t, storage.Write(ctx, "demo", "/a", "old", files.WriteModeTruncate, 0))
	changed := false
	server.Fault = func(ctx context.Context, call fileiotest.Call) error {
		if changed || call.Applied || call.Tool != "file_delete" {
			return nil
		}
		changed = true
		return other.Write(ctx, "demo", "/a", "new", files.WriteModeTruncate, 0)
	}
	require.ErrorIs(t, storage.Delete(ctx, "demo", "/a", false), files.ErrVersionConflict)
	require.Equal(t, map[string]string{"/a": "new"}, server.Snapshot("demo", "/"))
}

// TestMCPWriteKeepsUnknownOutcome reports that an earlier attempt may have been
// applied, even if a later attempt is definitely rejected or the context ends.
func TestMCPWriteKeepsUnknownOutcome(t *testing.T) {
	for _, reason := range []string{"rejected", "canceled"} {
		t.Run(reason, func(t *testing.T) {
			storage, server := newVersionedStorage(t)
			require.NoError(t, storage.Write(context.Background(), "demo", "/a", "old", files.WriteModeTruncate, 0))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			lost, later := false, false
			server.Fault = func(_ context.Context, call fileiotest.Call) error {
				switch {
				case call.Applied && call.Tool == "file_write" && !lost:
					lost = true
					return errors.New("injected connection loss")
				case call.Applied && call.Tool == "file_stat" && lost && reason == "canceled":
					later = true
					cancel() // The next attempt is never sent.
				case !call.Applied && call.Tool == "file_write" && lost:
					later = true
					return &files.ToolError{Code: files.ErrorCodeQuotaExceeded, Message: "quota exceeded"}
				}
				return nil
			}
			err := storage.Write(ctx, "demo", "/a", "new", files.WriteModeTruncate, 0)
			require.True(t, lost && later, "both failures must happen")
			require.ErrorIs(t, err, files.ErrOutcomeUnknown)
			if reason == "canceled" {
				require.ErrorIs(t, err, context.Canceled)
			} else {
				var toolErr *files.ToolError
				require.ErrorAs(t, err, &toolErr)
				require.Equal(t, files.ErrorCodeQuotaExceeded, toolErr.Code)
			}
			require.Equal(t, map[string]string{"/a": "new"}, server.Snapshot("demo", "/"))
		})
	}
}

// TestMCPLostCreateIsNotRepeated does not recreate a file that another client
// deleted after the first attempt had created it.
func TestMCPLostCreateIsNotRepeated(t *testing.T) {
	ctx := context.Background()
	storage, server := newVersionedStorage(t)
	other, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: server})
	require.NoError(t, err)
	lost := false
	server.Fault = func(ctx context.Context, call fileiotest.Call) error {
		if lost || !call.Applied || call.Tool != "file_write" {
			return nil
		}
		lost = true
		if err := other.Delete(ctx, "demo", "/a", false); err != nil {
			return err
		}
		return fileiotest.LostAcknowledgement()
	}
	_, err = storage.WriteVersion(ctx, "demo", "/a", "x", files.WriteModeAppend, 0, "")
	require.ErrorIs(t, err, files.ErrOutcomeUnknown)
	require.Empty(t, server.Snapshot("demo", "/"))
}

// TestMCPDeleteDeepTree deletes files below the deepest level of one listing.
func TestMCPDeleteDeepTree(t *testing.T) {
	ctx := context.Background()
	storage, server := newVersionedStorage(t)
	for _, depth := range []int{1, 31, 32, 33, 70} {
		require.NoError(t, storage.Write(ctx, "demo", "/dir"+strings.Repeat("/d", depth)+"/f", "x", files.WriteModeTruncate, 0))
	}
	require.NoError(t, storage.Delete(ctx, "demo", "/dir", true))
	require.Empty(t, server.Snapshot("demo", "/"))
}

// TestMCPVersionedLaterMutationObscuresLostWrite shows that the same retry
// conflict and read result can follow either outcome of the first append.
func TestMCPVersionedLaterMutationObscuresLostWrite(t *testing.T) {
	for _, applied := range []bool{false, true} {
		for _, remove := range []bool{false, true} {
			t.Run(fmt.Sprintf("applied_%t_deleted_%t", applied, remove), func(t *testing.T) {
				ctx := t.Context()
				storage, server := newVersionedStorage(t)
				other, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: server})
				require.NoError(t, err)
				const project, path = "demo", "/a"
				require.NoError(t, storage.Write(ctx, project, path, "base\n", files.WriteModeTruncate, 0))
				_, version, err := storage.StatVersion(ctx, project, path)
				require.NoError(t, err)
				fired := false
				server.Fault = func(ctx context.Context, call fileiotest.Call) error {
					if fired || call.Tool != "file_write" || call.Applied != applied {
						return nil
					}
					fired = true
					wantBefore := "base\n"
					if applied {
						wantBefore += "line\n"
					}
					require.Equal(t, wantBefore, server.Snapshot(project, "/")[path])
					if remove {
						require.NoError(t, other.Delete(ctx, project, path, false))
					} else {
						require.NoError(t, other.Write(ctx, project, path, "replacement\n", files.WriteModeTruncate, 0))
					}
					return fileiotest.LostAcknowledgement()
				}
				_, err = storage.WriteVersion(ctx, project, path, "line\n", files.WriteModeAppend, 0, version)
				require.ErrorIs(t, err, files.ErrOutcomeUnknown)
				require.True(t, fired)
				_, err = storage.WriteVersion(ctx, project, path, "line\n", files.WriteModeAppend, 0, version)
				require.ErrorIs(t, err, files.ErrVersionConflict)
				body, currentVersion, err := storage.ReadVersion(ctx, project, path, 0, -1)
				require.NoError(t, err)
				if remove {
					require.Empty(t, body)
					require.Empty(t, currentVersion)
				} else {
					require.Equal(t, "replacement\n", body)
					require.NotEmpty(t, currentVersion)
				}
			})
		}
	}
}
