package memory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v6/agents/files"
	"github.com/Laisky/go-utils/v6/agents/internal/fileiotest"
	"github.com/Laisky/go-utils/v6/agents/memory/internal/fault"
	storageengine "github.com/Laisky/go-utils/v6/agents/memory/storage"
	"github.com/Laisky/go-utils/v6/agents/memory/storage/local"
)

// recallText returns the number of recalled facts for a turn about topic.
func recallText(ctx context.Context, t *testing.T, engine *StandardEngine, topic string) int {
	t.Helper()
	out, err := engine.BeforeTurn(ctx, BeforeTurnInput{
		Project: recoveryProject, SessionID: recoverySession, TurnID: "query", CurrentInput: recoveryInput(topic).InputItems,
	})
	require.NoError(t, err)
	return len(out.RecallFactIDs)
}

// TestRecallWithoutRemoteWriteAccess keeps recall working for clients that could
// always read but not write, such as one with a read-only key or a full quota. The
// session can already have been used with transactions. Saving a turn still fails
// and changes nothing.
func TestRecallWithoutRemoteWriteAccess(t *testing.T) {
	for _, code := range []files.ErrorCode{files.ErrorCodePermissionDenied, files.ErrorCodeQuotaExceeded} {
		t.Run(string(code), func(t *testing.T) {
			ctx, server := t.Context(), fileiotest.New()
			writer, err := NewEngine(newDefaultMCP(t, server), recoveryConfig())
			require.NoError(t, err)
			require.NoError(t, writer.AfterTurn(ctx, recoveryInput("one")))
			before := server.Snapshot(recoveryProject, "/")
			server.Fault = func(_ context.Context, call fileiotest.Call) error {
				if !call.Applied && (call.Tool == "file_write" || call.Tool == "file_delete") {
					return &files.ToolError{Code: code, Message: "refused"}
				}
				return nil
			}
			reader, err := NewEngine(newDefaultMCP(t, server), recoveryConfig())
			require.NoError(t, err)
			require.Equal(t, 1, recallText(ctx, t, reader, "one"))
			var toolErr *files.ToolError
			require.ErrorAs(t, reader.AfterTurn(ctx, recoveryInput("two")), &toolErr)
			require.Equal(t, code, toolErr.Code)
			require.Equal(t, before, server.Snapshot(recoveryProject, "/"))
		})
	}
}

// TestRecallWhileLocalCommitIsPending keeps recall working while a committed turn
// cannot be applied, for example on a full disk, without compacting the context.
// Saving a turn fails until the pending one can be applied, and then succeeds.
func TestRecallWhileLocalCommitIsPending(t *testing.T) {
	root := t.TempDir()
	conf := recoveryConfig()
	conf.RecentContextItems = 1
	open := func() *StandardEngine {
		engine, err := NewEngine(newDefaultLocal(t, root), conf)
		require.NoError(t, err)
		return engine
	}
	for _, turn := range []string{"one", "two"} {
		require.NoError(t, open().AfterTurn(t.Context(), recoveryInput(turn)))
	}
	full := fault.With(t.Context(), func(step, _ string) error {
		if step == "apply" {
			return errBackendFault
		}
		return nil
	})
	require.ErrorIs(t, open().AfterTurn(full, recoveryInput("three")), errBackendFault)
	contextFile := filepath.Join(root, recoveryProject, filepath.FromSlash(runtimeContextPath(recoverySession)))
	before, err := os.ReadFile(contextFile)
	require.NoError(t, err)
	out, err := open().BeforeTurn(full, BeforeTurnInput{
		Project: recoveryProject, SessionID: recoverySession, TurnID: "query",
		CurrentInput: recoveryInput("one").InputItems, MaxInputTok: 1,
	})
	require.NoError(t, err)
	require.Len(t, out.RecallFactIDs, 2)
	after, err := os.ReadFile(contextFile)
	require.NoError(t, err)
	require.Equal(t, string(before), string(after), "the context must not be compacted")
	require.ErrorIs(t, open().AfterTurn(full, recoveryInput("four")), errBackendFault)

	// If only the first attempt fails, later writes succeed, but compaction changes
	// several files and still needs a transaction.
	failed := false
	temporary := fault.With(t.Context(), func(step, _ string) error {
		if step == "apply" && !failed {
			failed = true
			return errBackendFault
		}
		return nil
	})
	_, err = open().BeforeTurn(temporary, BeforeTurnInput{
		Project: recoveryProject, SessionID: recoverySession, TurnID: "query",
		CurrentInput: recoveryInput("one").InputItems, MaxInputTok: 1,
	})
	require.NoError(t, err)
	require.True(t, failed)
	after, err = os.ReadFile(contextFile)
	require.NoError(t, err)
	require.Contains(t, string(after), "three-in-0", "the pending turn can be applied now")
	require.NotContains(t, string(after), "compact_summary")

	require.NoError(t, open().AfterTurn(t.Context(), recoveryInput("three")))
	meta, err := open().loadMeta(t.Context(), recoveryProject, recoverySession)
	require.NoError(t, err)
	require.Equal(t, []string{"one", "two", "three"}, meta.ProcessedTurnIDs)
	require.Equal(t, 1, strings.Count(string(after), "three-in-0"))
}

// plainBackend is custom transactional storage. Its view has no optional writes,
// and cannot write the index.
type plainBackend struct{ *local.Engine }

// TransactionOwner opts in to the wrapper's own transactions.
func (b plainBackend) TransactionOwner() storageengine.Engine { return b }

// Transaction passes a plain view to fn.
func (b plainBackend) Transaction(
	ctx context.Context, project, sessionID string, fn func(storageengine.Engine) error,
) error {
	return b.Engine.Transaction(ctx, project, sessionID, func(view storageengine.Engine) error {
		return fn(plainView{view})
	})
}

// plainView hides everything but the ordinary operations.
type plainView struct{ storageengine.Engine }

// Write refuses to write the index.
func (v plainView) Write(
	ctx context.Context, project, target, content string, mode storageengine.WriteMode, offset int64,
) error {
	if target == activeFactsIndexPath(recoverySession) {
		return errBackendFault
	}
	return v.Engine.Write(ctx, project, target, content, mode, offset)
}

// TestRebuiltIndexIsOptionalWithoutOptionalWrites recalls facts although custom
// transactional storage cannot store the rebuilt index. Saving a turn still needs
// to store it.
func TestRebuiltIndexIsOptionalWithoutOptionalWrites(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	seed, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
	require.NoError(t, err)
	require.NoError(t, seed.AfterTurn(ctx, recoveryInput("one")))
	require.NoError(t, os.Remove(filepath.Join(root, recoveryProject, filepath.FromSlash(activeFactsIndexPath(recoverySession)))))
	backend, err := local.NewEngine(local.Config{RootDir: root})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, backend.Close()) })
	engine, err := NewEngine(plainBackend{backend}, recoveryConfig())
	require.NoError(t, err)
	require.Equal(t, 1, recallText(ctx, t, engine, "one"))
	require.ErrorIs(t, engine.AfterTurn(ctx, recoveryInput("two")), errBackendFault)
}

// TestDamagedSessionFilesAreRepaired continues sessions whose state documents were
// damaged by earlier versions. When two of them wrote one at the same time, the
// end of a longer document could stay behind a complete one. Every later turn of
// that session then failed.
func TestDamagedSessionFilesAreRepaired(t *testing.T) {
	state := filepath.FromSlash(metaStatePath(recoverySession))
	legacy := filepath.FromSlash(legacyMetaPath(recoverySession))
	watermarks := filepath.FromSlash(metaWatermarksPath(recoverySession))
	complete := `{"version":1,"latest_turn_id":"one","processed_turn_ids":["one"],"updated_at":"2026-11-10T00:00:00Z"}`
	for name, test := range map[string]struct {
		damaged map[string]string
		known   bool // The processed turns are still known.
	}{
		"end of an older document": {map[string]string{state: complete + `t":"2026"}`}, true},
		"in both copies":           {map[string]string{state: complete + `}`, legacy: complete + `]}`}, true},
		"unreadable":               {map[string]string{state: `0:00Z"}`}, true},
		"emptied before a crash":   {map[string]string{state: ""}, true},
		"unreadable copies":        {map[string]string{state: `0:00Z"}`, legacy: "\x00\x00"}, false},
		"wrong type":               {map[string]string{state: `["one"]`}, true},
		"watermarks":               {map[string]string{watermarks: `{"raw_event_count":1}1}`}, true},
		"unreadable watermarks":    {map[string]string{watermarks: `"`}, true},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, root := t.Context(), t.TempDir()
			engine, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
			require.NoError(t, err)
			require.NoError(t, engine.AfterTurn(ctx, recoveryInput("one")))
			for target, content := range test.damaged {
				require.NoError(t, os.WriteFile(filepath.Join(root, recoveryProject, target), []byte(content), 0o600))
			}
			require.Equal(t, 1, recallText(ctx, t, engine, "one"))
			require.NoError(t, engine.AfterTurn(ctx, recoveryInput("two")))

			want := []string{"two"}
			if test.known {
				want = []string{"one", "two"}
				require.NoError(t, engine.AfterTurn(ctx, recoveryInput("one")), "a repeated turn must stay known")
			}
			for _, target := range []string{state, legacy} {
				var meta MemoryMeta
				body, err := os.ReadFile(filepath.Join(root, recoveryProject, target))
				require.NoError(t, err)
				require.NoError(t, json.Unmarshal(body, &meta), "the document must be repaired")
				require.Equal(t, want, meta.ProcessedTurnIDs)
			}
			body, err := os.ReadFile(filepath.Join(root, recoveryProject, watermarks))
			require.NoError(t, err)
			var marks MemoryWatermarks
			require.NoError(t, json.Unmarshal(body, &marks), "the document must be repaired")
			require.Equal(t, "two", marks.LastProcessedTurnID)
			require.Equal(t, 2, recallText(ctx, t, engine, "two"))
		})
	}
}
