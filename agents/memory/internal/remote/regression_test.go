package remote

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v6/agents/files"
	"github.com/Laisky/go-utils/v6/agents/internal/fileiotest"
	"github.com/Laisky/go-utils/v6/agents/memory/storage"
)

// TestAppendAfterForeignTruncateIsAppliedOnce shortens a log from outside the
// protocol during a commit, and then loses the first append response.
func TestAppendAfterForeignTruncateIsAppliedOnce(t *testing.T) {
	for name, rotated := range map[string]string{"shorter": "rotated\n", "ends near the original size": strings.Repeat("r", 177) + "\n"} {
		t.Run(name, func(t *testing.T) {
			server := seedServer(t)
			foreign := newClient(t, server, patientOptions, nil)
			require.NoError(t, foreign.Write(t.Context(), testProject, testRoot+"log",
				strings.Repeat("old line\n", 20), storage.WriteModeTruncate, 0))
			var mu sync.Mutex
			committed, lost := false, false
			server.Fault = func(ctx context.Context, call fileiotest.Call) error {
				mu.Lock()
				first := !committed && call.Applied && strings.Contains(call.Content, `"state":"committed"`)
				committed = committed || first
				lose := committed && call.Applied && call.Path == testRoot+"log" && call.Content == "one\n" && !lost
				lost = lost || lose
				mu.Unlock()
				if first {
					return foreign.Write(ctx, testProject, testRoot+"log", rotated, storage.WriteModeTruncate, 0)
				}
				if lose {
					return fileiotest.LostAcknowledgement()
				}
				return nil
			}
			require.NoError(t, transfer(t.Context(), newClient(t, server, patientOptions, nil), "one"))
			require.True(t, lost)
			require.Equal(t, rotated+"one\n", server.Snapshot(testProject, testRoot)[testRoot+"log"])
		})
	}
}

// TestCreatingAppendKeepsForeignAppend combines both appends when another program
// creates the same file, such as a new day's log, during a commit.
func TestCreatingAppendKeepsForeignAppend(t *testing.T) {
	server := seedServer(t)
	foreign, committed := newClient(t, server, patientOptions, nil), false
	server.Fault = func(ctx context.Context, call fileiotest.Call) error {
		if committed || !call.Applied || !strings.Contains(call.Content, `"state":"committed"`) {
			return nil
		}
		committed = true
		return foreign.Write(ctx, testProject, testRoot+"shard", "foreign\n", storage.WriteModeAppend, 0)
	}
	require.NoError(t, newClient(t, server, patientOptions, nil).Transaction(t.Context(), testProject, testSession,
		func(view storage.Engine) error {
			return view.Write(t.Context(), testProject, testRoot+"shard", "ours\n", storage.WriteModeAppend, 0)
		}))
	require.True(t, committed)
	require.Equal(t, "foreign\nours\n", server.Snapshot(testProject, testRoot)[testRoot+"shard"])
}

// versionlessCaller applies matching writes but returns no version, as a server
// that predates versions does in a mixed deployment.
type versionlessCaller struct {
	server   *fileiotest.Server
	match    string
	stripped *int
}

// CallTool drops the result of matching writes.
func (caller versionlessCaller) CallTool(ctx context.Context, tool string, args, out any) error {
	encoded, err := json.Marshal(args)
	if err != nil {
		return errors.WithStack(err)
	}
	if tool == "file_write" && strings.Contains(string(encoded), caller.match) {
		*caller.stripped++
		return caller.server.CallTool(ctx, tool, args, nil)
	}
	return caller.server.CallTool(ctx, tool, args, out)
}

// TestCommitWithoutVersionIsResolved never reports an applied commit as aborted.
func TestCommitWithoutVersionIsResolved(t *testing.T) {
	server, stripped := seedServer(t), 0
	store, err := files.NewMCPStorage(files.MCPStorageConfig{
		Caller: versionlessCaller{server: server, match: `\"state\":\"committed\"`, stripped: &stripped},
	})
	require.NoError(t, err)
	require.NoError(t, transfer(t.Context(), New(store, fastOptions), "one"))
	require.Equal(t, 1, stripped, "the commit response must have lost its version")
	requireTransfers(t, server, "zero", "one")
}

// TestConflictingShapeIsRejected never commits a file below another file, which
// the server would always refuse to apply.
func TestConflictingShapeIsRejected(t *testing.T) {
	server, ctx := seedServer(t), t.Context()
	before := server.Snapshot(testProject, testRoot)
	err := newClient(t, server, fastOptions, nil).Transaction(ctx, testProject, testSession, func(view storage.Engine) error {
		return errors.Join(
			view.Write(ctx, testProject, testRoot+"a/b", "x", storage.WriteModeTruncate, 0),
			view.Delete(ctx, testProject, testRoot+"a/b", false),
			view.Write(ctx, testProject, testRoot+"a", "x", storage.WriteModeTruncate, 0))
	})
	require.ErrorContains(t, err, "transaction already uses")
	require.Equal(t, before, server.Snapshot(testProject, testRoot))
	require.Equal(t, stateIdle, controlState(t, server).State)
}

// TestStalledServerReturnsSoonAfterDeadline bounds how long a call can outlive its
// context while it resolves and applies a commit.
func TestStalledServerReturnsSoonAfterDeadline(t *testing.T) {
	server := seedServer(t)
	var committed atomic.Bool
	server.Fault = func(ctx context.Context, call fileiotest.Call) error {
		if call.Applied && strings.Contains(call.Content, `"state":"committed"`) {
			committed.Store(true)
		} else if committed.Load() {
			<-ctx.Done()
			return errors.WithStack(ctx.Err())
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := transfer(ctx, newClient(t, server, fastOptions, nil), "one")
	_, published := storage.PublishedCommit(err)
	require.True(t, published)
	// The documented limit is three seconds. Do not derive this from the constant,
	// or the test could not detect a change. The rest allows for a busy machine.
	require.Less(t, time.Since(started), 15*time.Second)
	committed.Store(false)
	server.Fault = nil
	require.NoError(t, transfer(t.Context(), newClient(t, server, fastOptions, nil), "one"))
	requireTransfers(t, server, "zero", "one")
}

// TestLargeContentIsCompared recognizes applied changes larger than one
// comparison, including multi-byte characters across its boundary.
func TestLargeContentIsCompared(t *testing.T) {
	big := "x" + strings.Repeat("世界", compareBytes/4) + "\n"
	for _, mode := range []storage.WriteMode{storage.WriteModeAppend, storage.WriteModeTruncate} {
		t.Run(string(mode), func(t *testing.T) {
			server, lost := seedServer(t), false
			server.Fault = func(_ context.Context, call fileiotest.Call) error {
				if !lost && call.Applied && call.Content == big {
					lost = true
					return fileiotest.LostAcknowledgement()
				}
				return nil
			}
			require.NoError(t, newClient(t, server, patientOptions, nil).Transaction(t.Context(), testProject, testSession,
				func(view storage.Engine) error {
					return view.Write(t.Context(), testProject, testRoot+"log", big, mode, 0)
				}))
			require.True(t, lost)
			want := big
			if mode == storage.WriteModeAppend {
				want = "zero\n" + big
			}
			require.Equal(t, want, server.Snapshot(testProject, testRoot)[testRoot+"log"])
		})
	}
}
