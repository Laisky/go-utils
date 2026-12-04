package remote

import (
	"context"
	"encoding/json"
	"fmt"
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

const (
	testProject = "demo"
	testSession = "s"
	testRoot    = "/memory/s/"
)

// fastOptions keeps protocol waits short without removing them.
var fastOptions = Options{Lease: 200 * time.Millisecond, Grace: 20 * time.Millisecond}

// patientOptions is for clients that compete without a dead lease owner. A long
// lease keeps a stalled test process from looking like one.
var patientOptions = Options{Lease: time.Minute, Grace: 20 * time.Millisecond}

// errClientDied makes a client unable to reach the server any more.
var errClientDied = errors.New("injected client death")

// newClient connects one independent client; a nil gate never fails.
func newClient(t *testing.T, server *fileiotest.Server, opts Options, gate func(tool string) error) *Engine {
	t.Helper()
	store, err := files.NewMCPStorage(files.MCPStorageConfig{
		Caller: &gatedCaller{server: server, gate: gate}, RetryDelays: []time.Duration{time.Millisecond},
	})
	require.NoError(t, err)
	return New(store, opts)
}

// gatedCaller lets a test stop one client without affecting the others.
type gatedCaller struct {
	server *fileiotest.Server
	gate   func(tool string) error
}

// CallTool forwards a call that the gate admits.
func (caller *gatedCaller) CallTool(ctx context.Context, tool string, args, out any) error {
	if caller.gate != nil {
		if err := caller.gate(tool); err != nil {
			return err
		}
	}
	return caller.server.CallTool(ctx, tool, args, out)
}

// transfer makes one interdependent change of every kind to four files.
func transfer(ctx context.Context, engine *Engine, id string) error {
	return engine.Transaction(ctx, testProject, testSession, func(view storage.Engine) error {
		marks, err := view.Read(ctx, testProject, testRoot+"marks", 0, -1)
		if err != nil {
			return errors.Wrap(err, "read marks")
		}
		if strings.Contains(marks, id+"\n") {
			return nil
		}
		for _, name := range []string{"log", "copy", "marks"} {
			if err = view.Write(ctx, testProject, testRoot+name, id+"\n", storage.WriteModeAppend, 0); err != nil {
				return errors.Wrap(err, "append")
			}
		}
		if err = view.Write(ctx, testProject, testRoot+"latest", id, storage.WriteModeTruncate, 0); err != nil {
			return errors.Wrap(err, "replace")
		}
		return errors.Wrap(view.Delete(ctx, testProject, testRoot+"old", false), "delete")
	})
}

// seedServer stores the state before a tested transaction.
func seedServer(t *testing.T) *fileiotest.Server {
	t.Helper()
	server := fileiotest.New()
	engine := newClient(t, server, fastOptions, nil)
	require.NoError(t, transfer(t.Context(), engine, "zero"))
	require.NoError(t, engine.Write(t.Context(), testProject, testRoot+"old", "obsolete", storage.WriteModeTruncate, 0))
	return server
}

// requireTransfers checks that each transfer was applied completely and once.
func requireTransfers(t *testing.T, server *fileiotest.Server, ids ...string) {
	t.Helper()
	log := strings.Join(ids, "\n") + "\n"
	require.Equal(t, map[string]string{
		testRoot + "log": log, testRoot + "copy": log, testRoot + "marks": log, testRoot + "latest": ids[len(ids)-1],
	}, server.Snapshot(testProject, testRoot))
}

// controlState returns the only control file's decoded state.
func controlState(t *testing.T, server *fileiotest.Server) control {
	t.Helper()
	controls := server.Snapshot(testProject, "/.memory-txn/")
	require.Len(t, controls, 1)
	var state control
	for _, body := range controls {
		require.NoError(t, json.Unmarshal([]byte(body), &state))
	}
	return state
}

// TestEveryLostAcknowledgement loses the response of each applied server call in
// turn, and fails each call before it is applied. One logical transaction must
// always converge to exactly one effect, whatever its first result was.
func TestEveryLostAcknowledgement(t *testing.T) {
	for _, applied := range []bool{false, true} {
		for at := 1; ; at++ {
			server := seedServer(t)
			count, fired := 0, false
			var mu sync.Mutex
			server.Fault = func(_ context.Context, call fileiotest.Call) error {
				mu.Lock()
				defer mu.Unlock()
				if call.Applied != applied {
					return nil
				}
				if count++; count == at {
					fired = true
					return fileiotest.LostAcknowledgement()
				}
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			err := transfer(ctx, newClient(t, server, fastOptions, nil), "one")
			cancel()
			server.Fault = nil
			if !fired {
				require.NoError(t, err)
				require.Greater(t, at, 10, "the faults must cover the whole protocol")
				break
			}
			require.NoErrorf(t, err, "a single lost response must be resolved (call %d, applied %t)", at, applied)
			requireTransfers(t, server, "zero", "one") // Before a retry could hide a missing commit.
			require.NoError(t, transfer(t.Context(), newClient(t, server, fastOptions, nil), "one"))
			requireTransfers(t, server, "zero", "one")
			require.Equal(t, stateIdle, controlState(t, server).State)
		}
	}
}

// TestEveryClientDeath stops a client after each of its calls, with and without
// that call being applied. Another client must find all of the transaction or
// none of it, and can always continue.
func TestEveryClientDeath(t *testing.T) {
	for _, applied := range []bool{false, true} {
		sawNone, sawAll := false, false
		for at := 1; ; at++ {
			server := seedServer(t)
			seeded := server.Snapshot(testProject, testRoot)
			calls := 0
			dead := false
			dying := newClient(t, server, fastOptions, func(string) error {
				if dead {
					return errClientDied
				}
				calls++
				if calls == at && !applied {
					dead = true
					return errClientDied
				}
				return nil
			})
			if applied {
				server.Fault = func(_ context.Context, call fileiotest.Call) error {
					if call.Applied && calls == at && !dead {
						dead = true
						return errClientDied
					}
					return nil
				}
			}
			// The dead client's own detached cleanup must not delay the test.
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			err := transfer(ctx, dying, "one")
			cancel()
			server.Fault = nil
			if !dead {
				require.NoError(t, err)
				if calls < at {
					break // Every call has been covered.
				}
				continue // This call was rejected, as the probe is, so it had no effect.
			}
			ctx, cancel = context.WithTimeout(t.Context(), 20*time.Second)
			survivor := newClient(t, server, fastOptions, nil)
			var marks string
			require.NoError(t, survivor.Transaction(ctx, testProject, testSession, func(view storage.Engine) error {
				var readErr error
				marks, readErr = view.Read(ctx, testProject, testRoot+"marks", 0, -1)
				return readErr
			}))
			if strings.Contains(marks, "one") {
				sawAll = true
				requireTransfers(t, server, "zero", "one")
			} else {
				sawNone = true
				require.Error(t, err, "an uncommitted transaction must not report success")
				require.Equal(t, seeded, server.Snapshot(testProject, testRoot))
				require.NoError(t, survivor.Delete(ctx, testProject, testRoot+"old", false))
			}
			require.NoError(t, transfer(ctx, newClient(t, server, fastOptions, nil), "one"))
			requireTransfers(t, server, "zero", "one")
			cancel()
		}
		require.True(t, sawNone && sawAll, "faults must occur on both sides of the commit point")
	}
}

// TestStaleOwnerIsFenced lets a lease expire inside a transaction. The session
// must be taken over, and the previous owner must not change anything.
func TestStaleOwnerIsFenced(t *testing.T) {
	ctx := t.Context()
	server := seedServer(t)
	slow, fast := newClient(t, server, fastOptions, nil), newClient(t, server, fastOptions, nil)
	err := slow.Transaction(ctx, testProject, testSession, func(view storage.Engine) error {
		if err := view.Write(ctx, testProject, testRoot+"latest", "stale", storage.WriteModeTruncate, 0); err != nil {
			return err
		}
		// No storage access renews the lease while the other client waits it out.
		return transfer(ctx, fast, "one")
	})
	require.ErrorIs(t, err, ErrLeaseLost)
	_, published := storage.PublishedCommit(err)
	require.False(t, published)
	requireTransfers(t, server, "zero", "one")
	require.NoError(t, transfer(ctx, slow, "two"))
	requireTransfers(t, server, "zero", "one", "two")
}

// TestReadOnlyStaleOwnerFails rejects a result that may mix two states.
func TestReadOnlyStaleOwnerFails(t *testing.T) {
	ctx := t.Context()
	server := seedServer(t)
	err := newClient(t, server, fastOptions, nil).Transaction(ctx, testProject, testSession,
		func(view storage.Engine) error {
			if _, err := view.Read(ctx, testProject, testRoot+"log", 0, -1); err != nil {
				return err
			}
			return transfer(ctx, newClient(t, server, fastOptions, nil), "one")
		})
	require.ErrorIs(t, err, ErrLeaseLost)
}

// TestActiveOwnerRenewsLease keeps ownership for several lease durations while a
// transaction keeps using storage, so a waiting client cannot take over. The
// injected clock advances only after the waiter has observed each renewal.
func TestActiveOwnerRenewsLease(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	server := seedServer(t)
	var elapsed, polls atomic.Int64
	opts := patientOptions
	started := time.Now()
	opts.Now = func() time.Time { return started.Add(time.Duration(elapsed.Load())) }
	owner := newClient(t, server, opts, nil)
	waiter := newClient(t, server, opts, func(string) error { polls.Add(1); return nil })
	waited := make(chan error, 1)
	require.NoError(t, owner.Transaction(ctx, testProject, testSession, func(view storage.Engine) error {
		go func() { waited <- transfer(ctx, waiter, "two") }()
		for step := range 9 {
			// Two later polls mean that one complete read followed the last renewal.
			for seen := polls.Load(); polls.Load() < seen+2; {
				select {
				case err := <-waited:
					return errors.Errorf("the waiter took over an active session: %v", err)
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(time.Millisecond):
				}
			}
			elapsed.Add(int64(opts.Lease) / 2)
			// A distinct missing path bypasses the view's metadata cache.
			if _, err := view.Stat(ctx, testProject, fmt.Sprintf("%sprobe-%d", testRoot, step)); err != nil {
				return err
			}
		}
		for _, name := range []string{"log", "copy", "marks"} {
			if err := view.Write(ctx, testProject, testRoot+name, "one\n", storage.WriteModeAppend, 0); err != nil {
				return err
			}
		}
		return view.Delete(ctx, testProject, testRoot+"old", false)
	}))
	require.NoError(t, <-waited)
	requireTransfers(t, server, "zero", "one", "two")
}

// TestDelayedCommitCannotLandAfterAbort delivers a commit request only after its
// client has concluded that it failed. The conclusion must remain true.
func TestDelayedCommitCannotLandAfterAbort(t *testing.T) {
	ctx := t.Context()
	server := seedServer(t)
	var delayed map[string]any
	caller := &delayingCaller{server: server, delay: func(tool string, args map[string]any) bool {
		content, _ := args["content"].(string)
		if tool == "file_write" && delayed == nil && strings.Contains(content, `"state":"committed"`) {
			delayed = args
			return true
		}
		return false
	}}
	store, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: caller})
	require.NoError(t, err)
	err = transfer(ctx, New(store, fastOptions), "one")
	require.ErrorContains(t, err, "not committed")
	require.NotNil(t, delayed)
	require.ErrorIs(t, server.CallTool(ctx, "file_write", delayed, nil), files.ErrVersionConflict)
	require.Equal(t, "zero", server.Snapshot(testProject, testRoot)[testRoot+"latest"])
	require.Equal(t, stateIdle, controlState(t, server).State)
}

// TestLostCommitFinishedByAnotherClient loses a commit response while another
// client finishes that transaction and commits its own. The first client must
// still learn that its transaction succeeded.
func TestLostCommitFinishedByAnotherClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	server := seedServer(t)
	other, lost := newClient(t, server, patientOptions, nil), false
	server.Fault = func(_ context.Context, call fileiotest.Call) error {
		if lost || !call.Applied || !strings.Contains(call.Content, `"state":"committed"`) {
			return nil
		}
		lost = true
		if err := transfer(ctx, other, "two"); err != nil {
			return err
		}
		return fileiotest.LostAcknowledgement()
	}
	require.NoError(t, transfer(ctx, newClient(t, server, patientOptions, nil), "one"))
	require.True(t, lost)
	requireTransfers(t, server, "zero", "one", "two")
	require.Equal(t, int64(3), controlState(t, server).Commits)
}

// delayingCaller withholds selected requests and reports a transport failure.
type delayingCaller struct {
	server *fileiotest.Server
	delay  func(tool string, args map[string]any) bool
}

// CallTool forwards requests that are not withheld.
func (caller *delayingCaller) CallTool(ctx context.Context, tool string, args, out any) error {
	if typed, ok := args.(map[string]any); ok && caller.delay(tool, typed) {
		return errors.New("injected connection loss")
	}
	return caller.server.CallTool(ctx, tool, args, out)
}

// TestCompetingHelpersApplyOnce has several clients finish the same abandoned
// commit while it is being followed by new transactions.
func TestCompetingHelpersApplyOnce(t *testing.T) {
	for range 5 {
		server := seedServer(t)
		dead := false
		server.Fault = func(_ context.Context, call fileiotest.Call) error {
			if call.Applied && strings.Contains(call.Content, `"state":"committed"`) {
				dead = true
			}
			return nil
		}
		dying := newClient(t, server, patientOptions, func(string) error {
			if dead {
				return errClientDied
			}
			return nil
		})
		_, published := storage.PublishedCommit(transfer(t.Context(), dying, "one"))
		require.True(t, published, "a confirmed commit is durable even if it cannot be applied yet")
		server.Fault = nil
		require.Equal(t, stateCommitted, controlState(t, server).State)

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		results := make(chan error, 6)
		for range cap(results) {
			helper := newClient(t, server, patientOptions, nil)
			go func() { results <- transfer(ctx, helper, "two") }()
		}
		for range cap(results) {
			require.NoError(t, <-results)
		}
		cancel()
		requireTransfers(t, server, "zero", "one", "two")
	}
}

// TestDelayedHelperCannotUndoLaterTransactions pauses one helper before each of
// its mutations while other clients finish that transaction and commit more.
func TestDelayedHelperCannotUndoLaterTransactions(t *testing.T) {
	for at := 1; at <= 5; at++ {
		t.Run(fmt.Sprintf("mutation_%d", at), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			server := seedServer(t)
			mutations, paused := 0, false
			delayedClient := newClient(t, server, patientOptions, func(tool string) error {
				if controlOnly := tool != "file_write" && tool != "file_delete"; controlOnly || paused {
					return nil
				}
				if mutations++; mutations == at+2 { // After the lease and the commit.
					paused = true
					other := newClient(t, server, patientOptions, nil)
					if err := transfer(ctx, other, "two"); err != nil {
						return err
					}
					return transfer(ctx, other, "three")
				}
				return nil
			})
			require.NoError(t, transfer(ctx, delayedClient, "one"))
			require.True(t, paused)
			requireTransfers(t, server, "zero", "one", "two", "three")
		})
	}
}

// TestForeignChangesArePreserved covers unconditional writes made between a
// transaction's snapshot and its application.
func TestForeignChangesArePreserved(t *testing.T) {
	ctx := t.Context()
	server := seedServer(t)
	foreign := newClient(t, server, fastOptions, nil)
	changed := false
	server.Fault = func(ctx context.Context, call fileiotest.Call) error {
		if changed || !call.Applied || !strings.Contains(call.Content, `"state":"committed"`) {
			return nil
		}
		changed = true
		for _, name := range []string{"log", "old"} {
			if err := foreign.Write(ctx, testProject, testRoot+name, "foreign\n", storage.WriteModeAppend, 0); err != nil {
				return err
			}
		}
		return nil
	}
	require.NoError(t, transfer(ctx, newClient(t, server, fastOptions, nil), "one"))
	require.True(t, changed)
	state := server.Snapshot(testProject, testRoot)
	require.Equal(t, "zero\nforeign\none\n", state[testRoot+"log"])
	require.Equal(t, "zero\none\n", state[testRoot+"copy"])
	require.Equal(t, "obsoleteforeign\n", state[testRoot+"old"], "a changed file must not be deleted")
}

// TestSnapshotRejectsForeignChange aborts when a file changes between two reads.
func TestSnapshotRejectsForeignChange(t *testing.T) {
	ctx := t.Context()
	server := seedServer(t)
	engine, foreign := newClient(t, server, fastOptions, nil), newClient(t, server, fastOptions, nil)
	err := engine.Transaction(ctx, testProject, testSession, func(view storage.Engine) error {
		if _, err := view.Read(ctx, testProject, testRoot+"log", 0, -1); err != nil {
			return err
		}
		if err := foreign.Write(ctx, testProject, testRoot+"log", "foreign\n", storage.WriteModeAppend, 0); err != nil {
			return err
		}
		_, _ = view.Read(ctx, testProject, testRoot+"log", 0, -1) // An ignored error must still abort.
		return view.Write(ctx, testProject, testRoot+"latest", "mixed", storage.WriteModeTruncate, 0)
	})
	require.ErrorIs(t, err, files.ErrVersionConflict)
	require.Equal(t, "zero", server.Snapshot(testProject, testRoot)[testRoot+"latest"])
	require.Equal(t, stateIdle, controlState(t, server).State)
}

// TestDefiniteRejectionAborts returns the session to idle immediately when the
// server refuses the commit record, for example because it is too large.
func TestDefiniteRejectionAborts(t *testing.T) {
	ctx := t.Context()
	server := seedServer(t)
	server.MaxPayload = 4096
	engine := newClient(t, server, fastOptions, nil)
	noise := make([]byte, 0, 64<<10)
	for state := uint32(1); len(noise) < cap(noise); {
		state = state*1664525 + 1013904223
		noise = append(noise, 'a'+byte(state>>24)%26)
	}
	var toolErr *files.ToolError
	err := engine.Transaction(ctx, testProject, testSession, func(view storage.Engine) error {
		return view.Write(ctx, testProject, testRoot+"latest", string(noise), storage.WriteModeTruncate, 0)
	})
	require.ErrorAs(t, err, &toolErr)
	require.Equal(t, files.ErrorCodePayloadTooLarge, toolErr.Code)
	require.Equal(t, stateIdle, controlState(t, server).State)
	require.Equal(t, "zero", server.Snapshot(testProject, testRoot)[testRoot+"latest"])
}

// TestPrunedOutcomeStaysUnknown does not report an abort when the window of
// finished transactions no longer covers the time since the lease was taken.
func TestPrunedOutcomeStaysUnknown(t *testing.T) {
	ctx := t.Context()
	for _, commits := range []int64{completedWindow, completedWindow + 1} {
		server := seedServer(t)
		engine := newClient(t, server, fastOptions, nil)
		held, err := engine.acquire(ctx, session{project: testProject, name: testSession, path: "/.memory-txn/pruned.json"})
		require.NoError(t, err)
		moved := held.control.next(stateIdle)
		moved.Commits += commits
		_, err = engine.writeControl(ctx, held.session, &moved, held.version)
		require.NoError(t, err)
		_, _, _, err = engine.resolve(ctx, held, "missing", files.ErrOutcomeUnknown)
		if commits <= completedWindow {
			require.ErrorIs(t, err, ErrLeaseLost, "the window proves that nothing was committed")
			require.NotErrorIs(t, err, files.ErrOutcomeUnknown)
		} else {
			require.ErrorIs(t, err, files.ErrOutcomeUnknown)
			require.NotErrorIs(t, err, ErrLeaseLost)
		}
	}
}

// TestUnsupportedStateFailsClosed never interprets a newer protocol state.
func TestUnsupportedStateFailsClosed(t *testing.T) {
	ctx := t.Context()
	server := seedServer(t)
	engine := newClient(t, server, fastOptions, nil)
	for path := range server.Snapshot(testProject, "/.memory-txn/") {
		require.NoError(t, engine.Write(ctx, testProject, path, `{"format":"`+controlFormat+`","version":2}`,
			storage.WriteModeTruncate, 0))
	}
	before := server.Snapshot(testProject, "/")
	require.ErrorContains(t, transfer(ctx, engine, "one"), "unsupported memory session state")
	require.Equal(t, before, server.Snapshot(testProject, "/"))
}

// TestUnversionedServerIsRejectedBeforeWork makes no change to an older server.
func TestUnversionedServerIsRejectedBeforeWork(t *testing.T) {
	server := fileiotest.New()
	server.Unversioned = true
	called := false
	err := newClient(t, server, fastOptions, nil).Transaction(t.Context(), testProject, testSession,
		func(storage.Engine) error { called = true; return nil })
	require.ErrorIs(t, err, files.ErrVersioningUnsupported)
	require.ErrorIs(t, err, storage.ErrTransactionsUnsupported)
	require.False(t, called)
	require.Empty(t, server.Snapshot(testProject, "/"))
}

// TestCanceledWaiterLeavesSessionUsable gives up without keeping a lease, and
// repeated short waits still reach the takeover of a dead owner.
func TestCanceledWaiterLeavesSessionUsable(t *testing.T) {
	server := seedServer(t)
	dead := false
	owner := newClient(t, server, fastOptions, func(string) error {
		if dead {
			return errClientDied
		}
		return nil
	})
	require.Error(t, owner.Transaction(t.Context(), testProject, testSession, func(storage.Engine) error {
		dead = true
		return errClientDied
	}))
	waiter := newClient(t, server, fastOptions, nil)
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), fastOptions.Lease/4)
		defer cancel()
		return transfer(ctx, waiter, "one") == nil
	}, 20*time.Second, time.Millisecond, "waits shorter than the lease must accumulate")
	requireTransfers(t, server, "zero", "one")
}

// TestOrdinaryOperationsFollowContract treats missing paths as empty.
func TestOrdinaryOperationsFollowContract(t *testing.T) {
	ctx := t.Context()
	engine := newClient(t, fileiotest.New(), fastOptions, nil)
	body, err := engine.Read(ctx, testProject, "/missing", 0, -1)
	require.NoError(t, err)
	require.Empty(t, body)
	entries, more, err := engine.List(ctx, testProject, "/missing", 1, 1)
	require.NoError(t, err)
	require.Empty(t, entries)
	require.False(t, more)
	require.NoError(t, engine.Delete(ctx, testProject, "/missing", false))
	require.NoError(t, engine.Write(ctx, testProject, "/a", "text", storage.WriteModeTruncate, 0))
	chunks, err := engine.Search(ctx, testProject, "text", "/", 1)
	require.NoError(t, err)
	require.Len(t, chunks, 1)
	info, err := engine.Stat(ctx, testProject, "/a")
	require.NoError(t, err)
	require.Equal(t, int64(4), info.SizeBytes)
}
