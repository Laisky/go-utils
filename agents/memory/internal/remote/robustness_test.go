package remote

import (
	"context"
	"fmt"
	"math"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v7/agents/files"
	"github.com/Laisky/go-utils/v7/agents/internal/fileiotest"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
	"github.com/Laisky/go-utils/v7/agents/memory/storage"
)

// TestInvalidOverwriteIsRejected rejects an overwrite that splits a character
// before the commit point, where the server could never apply it.
func TestInvalidOverwriteIsRejected(t *testing.T) {
	server, ctx := seedServer(t), t.Context()
	engine := newClient(t, server, fastOptions, nil)
	require.NoError(t, engine.Write(ctx, testProject, testRoot+"text", "é", storage.WriteModeTruncate, 0))
	overwrite := func(content string, offset int64) error {
		return engine.Transaction(ctx, testProject, testSession, func(view storage.Engine) error {
			return view.Write(ctx, testProject, testRoot+"text", content, storage.WriteModeOverwrite, offset)
		})
	}
	require.ErrorContains(t, overwrite("X", 1), "UTF-8")
	require.Equal(t, stateIdle, controlState(t, server).State)
	require.NoError(t, overwrite("XY", 0))
	require.Equal(t, "XY", server.Snapshot(testProject, testRoot)[testRoot+"text"])
}

// TestOptionalChangesCannotBlockCommit drops telemetry that the server refuses,
// with and without required changes. Compressible telemetry is only refused when
// it is applied, but other telemetry already makes the commit request too large.
func TestOptionalChangesCannotBlockCommit(t *testing.T) {
	noise := make([]byte, 0, 8192)
	for state := uint32(1); len(noise) < cap(noise); {
		state = state*1664525 + 1013904223
		noise = append(noise, 'a'+byte(state>>24)%26)
	}
	for _, telemetry := range []string{strings.Repeat("m", 8192), string(noise)} {
		for _, required := range []bool{true, false} {
			requireOptionalDropped(t, telemetry, required)
		}
	}
}

// requireOptionalDropped commits telemetry that is over the server's limit.
func requireOptionalDropped(t *testing.T, telemetry string, required bool) {
	t.Helper()
	server, ctx := seedServer(t), t.Context()
	server.MaxPayload = 4096
	err := newClient(t, server, fastOptions, nil).Transaction(ctx, testProject, testSession, func(view storage.Engine) error {
		optional, ok := view.(*txn.View)
		require.True(t, ok)
		if err := optional.WriteOptional(ctx, testProject, testRoot+"metrics", telemetry); err != nil {
			return err
		}
		if !required {
			return nil
		}
		return view.Write(ctx, testProject, testRoot+"latest", "kept", storage.WriteModeTruncate, 0)
	})
	require.NoError(t, err, "required=%t", required)
	state := server.Snapshot(testProject, testRoot)
	require.NotContains(t, state, testRoot+"metrics")
	require.Equal(t, required, state[testRoot+"latest"] == "kept")
	require.Equal(t, stateIdle, controlState(t, server).State)
}

// TestForeignTextIsNotOurAppend adds its own line although another program has
// appended a line that ends with the same bytes.
func TestForeignTextIsNotOurAppend(t *testing.T) {
	server, committed := seedServer(t), false
	foreign := newClient(t, server, patientOptions, nil)
	server.Fault = func(ctx context.Context, call fileiotest.Call) error {
		if committed || !call.Applied || !strings.Contains(call.Content, `"state":"committed"`) {
			return nil
		}
		committed = true
		return foreign.Write(ctx, testProject, testRoot+"log", "xone\n", storage.WriteModeAppend, 0)
	}
	require.NoError(t, transfer(t.Context(), newClient(t, server, patientOptions, nil), "one"))
	require.Equal(t, "zero\nxone\none\n", server.Snapshot(testProject, testRoot)[testRoot+"log"])
}

// TestRebasedAppendIsAppliedOnce moves an append behind another program's text,
// loses its response, and adds more foreign text than any bounded search covers.
func TestRebasedAppendIsAppliedOnce(t *testing.T) {
	server := seedServer(t)
	foreign := newClient(t, server, patientOptions, nil)
	committed, lost := false, false
	server.Fault = func(ctx context.Context, call fileiotest.Call) error {
		switch {
		case !committed && call.Applied && strings.Contains(call.Content, `"state":"committed"`):
			committed = true
			return foreign.Write(ctx, testProject, testRoot+"log", "before\n", storage.WriteModeAppend, 0)
		case !lost && call.Applied && call.Path == testRoot+"log" && call.Content == "one\n":
			lost = true
			if err := foreign.Write(ctx, testProject, testRoot+"log",
				strings.Repeat("after\n", 400_000), storage.WriteModeAppend, 0); err != nil {
				return err
			}
			return fileiotest.LostAcknowledgement()
		}
		return nil
	}
	require.NoError(t, transfer(t.Context(), newClient(t, server, patientOptions, nil), "one"))
	require.True(t, lost)
	body := server.Snapshot(testProject, testRoot)[testRoot+"log"]
	require.True(t, strings.HasPrefix(body, "zero\nbefore\none\nafter\n"))
	require.Equal(t, 1, strings.Count(body, "one\n"))
}

// TestUnsentRenewalDoesNotExtendLease keeps the lease's start time if a renewal
// never reached the server, so that the owner renews again in time.
func TestUnsentRenewalDoesNotExtendLease(t *testing.T) {
	server := seedServer(t)
	var elapsed, drop atomic.Int64
	started := time.Now()
	opts := patientOptions
	opts.Now = func() time.Time { return started.Add(time.Duration(elapsed.Load())) }
	store, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: &delayingCaller{
		server: server, delay: func(tool string, _ map[string]any) bool {
			return tool == "file_write" && drop.Add(-1) >= 0
		}}})
	require.NoError(t, err)
	engine := New(store, opts)
	held, err := engine.acquire(t.Context(), session{project: testProject, name: testSession, path: "/.memory-txn/renew.json"})
	require.NoError(t, err)
	before := held.version
	elapsed.Store(int64(opts.Lease) / 2)
	drop.Store(1)
	require.NoError(t, engine.renew(t.Context(), held))
	require.NotEqual(t, before, held.version, "a renewal must be confirmed before it counts")
	elapsed.Store(int64(opts.Lease))
	drop.Store(1 << 20)
	require.Error(t, engine.renew(t.Context(), held))
}

// TestFencedCommitIsADefiniteAbort never applies the commit request, and then
// loses the response of the update that fences it off. Both results are known.
func TestFencedCommitIsADefiniteAbort(t *testing.T) {
	server, fenced := seedServer(t), false
	server.Fault = func(_ context.Context, call fileiotest.Call) error {
		if call.Applied && !fenced && strings.Contains(call.Content, `"state":"idle"`) {
			fenced = true
			return errClientDied
		}
		return nil
	}
	store, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: &delayingCaller{
		server: server, delay: func(_ string, args map[string]any) bool {
			content, _ := args["content"].(string)
			return strings.Contains(content, `"state":"committed"`)
		}}})
	require.NoError(t, err)
	err = transfer(t.Context(), New(store, fastOptions), "one")
	require.True(t, fenced)
	require.ErrorIs(t, err, ErrLeaseLost)
	require.NotErrorIs(t, err, files.ErrOutcomeUnknown)
	require.Equal(t, "zero", server.Snapshot(testProject, testRoot)[testRoot+"latest"])
}

// TestMovedAppendSurvivesClientDeath stops a client right after its moved append
// was applied. Another client must find the append at its new position, which
// only the control file can tell it, and must not add it again.
func TestMovedAppendSurvivesClientDeath(t *testing.T) {
	server, committed := seedServer(t), false
	foreign := newClient(t, server, patientOptions, nil)
	var dead atomic.Bool
	server.Fault = func(ctx context.Context, call fileiotest.Call) error {
		switch {
		case !committed && call.Applied && strings.Contains(call.Content, `"state":"committed"`):
			committed = true
			return foreign.Write(ctx, testProject, testRoot+"log", "foreign\n", storage.WriteModeAppend, 0)
		case !dead.Load() && call.Applied && call.Path == testRoot+"log" && call.Content == "one\n":
			dead.Store(true)
			return errClientDied
		}
		return nil
	}
	dying := newClient(t, server, patientOptions, func(string) error {
		if dead.Load() {
			return errClientDied
		}
		return nil
	})
	_, published := storage.PublishedCommit(transfer(t.Context(), dying, "one"))
	require.True(t, published)
	require.True(t, dead.Load())
	require.Equal(t, stateCommitted, controlState(t, server).State)
	require.Equal(t, "zero\nforeign\none\n", server.Snapshot(testProject, testRoot)[testRoot+"log"])

	require.NoError(t, transfer(t.Context(), newClient(t, server, patientOptions, nil), "one"))
	require.Equal(t, "zero\nforeign\none\n", server.Snapshot(testProject, testRoot)[testRoot+"log"])
	require.Equal(t, "zero\none\n", server.Snapshot(testProject, testRoot)[testRoot+"copy"])
	require.Equal(t, stateIdle, controlState(t, server).State)
}

// TestLostCommitUsesCurrentJournal loses the response to a commit. Before its
// owner checks the result, another client moves the append behind foreign text,
// applies it there and stops. The owner must continue with the updated journal and
// report success. If it stops as well, a later client must finish the commit.
func TestLostCommitUsesCurrentJournal(t *testing.T) {
	for _, ownerStops := range []bool{false, true} {
		t.Run(fmt.Sprintf("owner_stops_%t", ownerStops), func(t *testing.T) {
			server, committed := seedServer(t), false
			foreign := newClient(t, server, patientOptions, nil)
			var dead atomic.Bool
			stopped := func(string) error {
				if dead.Load() {
					return errClientDied
				}
				return nil
			}
			helper := newClient(t, server, patientOptions, stopped)
			var helperErr error
			server.Fault = func(ctx context.Context, call fileiotest.Call) error {
				switch {
				case !committed && call.Applied && strings.Contains(call.Content, `"state":"committed"`):
					committed = true
					if err := foreign.Write(ctx, testProject, testRoot+"log", "foreign\n", storage.WriteModeAppend, 0); err != nil {
						return err
					}
					helperErr = helper.Transaction(ctx, testProject, testSession, func(storage.Engine) error { return nil })
					return fileiotest.LostAcknowledgement()
				case committed && !dead.Load() && call.Applied && call.Path == testRoot+"log" && call.Content == "one\n":
					dead.Store(true)
					return errClientDied
				}
				return nil
			}
			var gate func(string) error
			if ownerStops {
				gate = stopped
			}
			err := transfer(t.Context(), newClient(t, server, patientOptions, gate), "one")
			require.True(t, dead.Load())
			require.ErrorIs(t, helperErr, errClientDied, "the helper must stop before it finishes")
			if ownerStops {
				require.ErrorIs(t, err, files.ErrOutcomeUnknown)
				require.Equal(t, stateCommitted, controlState(t, server).State)
				require.NoError(t, transfer(t.Context(), newClient(t, server, patientOptions, nil), "one"))
			} else {
				require.NoError(t, err, "the commit succeeded")
			}
			state := server.Snapshot(testProject, testRoot)
			require.Equal(t, "zero\nforeign\none\n", state[testRoot+"log"])
			require.Equal(t, "zero\none\n", state[testRoot+"copy"])
			require.Equal(t, "zero\none\n", state[testRoot+"marks"])
			require.Equal(t, "one", state[testRoot+"latest"])
			require.Equal(t, stateIdle, controlState(t, server).State)
		})
	}
}

// TestJournalOfAnotherProjectIsRejected copies an unfinished commit to a project
// whose name differs only in case. A server can treat the two names as separate
// projects, so the commit must not be applied there.
func TestJournalOfAnotherProjectIsRejected(t *testing.T) {
	server := seedServer(t)
	other := strings.ToUpper(testProject)
	var dead atomic.Bool
	server.Fault = func(_ context.Context, call fileiotest.Call) error {
		if call.Applied && strings.Contains(call.Content, `"state":"committed"`) {
			dead.Store(true)
			return errClientDied
		}
		return nil
	}
	owner := newClient(t, server, fastOptions, func(string) error {
		if dead.Load() {
			return errClientDied
		}
		return nil
	})
	require.Error(t, owner.Transaction(t.Context(), other, testSession, func(view storage.Engine) error {
		return view.Write(t.Context(), other, testRoot+"secret", "other project", storage.WriteModeTruncate, 0)
	}))
	require.True(t, dead.Load())
	server.Fault = nil

	store, err := files.NewMCPStorage(files.MCPStorageConfig{Caller: server})
	require.NoError(t, err)
	controls := server.Snapshot(other, "/.memory-txn/")
	require.Len(t, controls, 1)
	for path, body := range controls {
		require.Contains(t, body, `"state":"committed"`)
		require.NoError(t, store.Write(t.Context(), testProject, path, body, storage.WriteModeTruncate, 0))
	}
	before := server.Snapshot(testProject, "/")
	require.ErrorContains(t, transfer(t.Context(), newClient(t, server, fastOptions, nil), "one"), "another project")
	require.Equal(t, before, server.Snapshot(testProject, "/"))

	// Its own project can still finish it.
	require.NoError(t, newClient(t, server, fastOptions, nil).Transaction(
		t.Context(), other, testSession, func(storage.Engine) error { return nil }))
	require.Equal(t, "other project", server.Snapshot(other, testRoot)[testRoot+"secret"])
}

// TestCompetingClientsMoveAppendOnce has several clients finish a transaction
// whose append must move behind another program's text.
func TestCompetingClientsMoveAppendOnce(t *testing.T) {
	for range 5 {
		server, committed := seedServer(t), false
		foreign := newClient(t, server, patientOptions, nil)
		dead := false
		server.Fault = func(ctx context.Context, call fileiotest.Call) error {
			if committed || !call.Applied || !strings.Contains(call.Content, `"state":"committed"`) {
				return nil
			}
			committed = true
			err := foreign.Write(ctx, testProject, testRoot+"log", "foreign\n", storage.WriteModeAppend, 0)
			dead = true
			return err
		}
		dying := newClient(t, server, patientOptions, func(string) error {
			if dead {
				return errClientDied
			}
			return nil
		})
		_, published := storage.PublishedCommit(transfer(t.Context(), dying, "one"))
		require.True(t, published)
		server.Fault = nil
		results := make(chan error, 6)
		for range cap(results) {
			helper := newClient(t, server, patientOptions, nil)
			go func() {
				results <- helper.Transaction(t.Context(), testProject, testSession, func(storage.Engine) error { return nil })
			}()
		}
		for range cap(results) {
			require.NoError(t, <-results)
		}
		require.Equal(t, "zero\nforeign\none\n", server.Snapshot(testProject, testRoot)[testRoot+"log"])
		require.Equal(t, "zero\none\n", server.Snapshot(testProject, testRoot)[testRoot+"copy"])
	}
}

// TestLeaseDurationIsBounded accepts neither an overflowing nor a negative value.
func TestLeaseDurationIsBounded(t *testing.T) {
	for value, want := range map[int64]time.Duration{
		math.MaxInt64: maxLease, math.MinInt64: time.Millisecond, 0: time.Millisecond, 15_000: 15 * time.Second,
	} {
		require.Equal(t, want, control{LeaseMS: value}.leaseDuration(), "%d", value)
	}
}

// TestObservationsExpire drops only observations that are no longer used.
func TestObservationsExpire(t *testing.T) {
	now := time.Now()
	engine := New(nil, Options{Now: func() time.Time { return now }})
	for index := range observationSweep {
		require.False(t, engine.unchangedFor(session{path: fmt.Sprint(index)}, "v", time.Hour))
	}
	now = now.Add(2*maxLease + time.Second)
	require.False(t, engine.unchangedFor(session{path: "0"}, "v", time.Hour), "its timing continues")
	require.False(t, engine.unchangedFor(session{path: "new"}, "v", time.Hour))
	require.Len(t, engine.observed, 2)
	now = now.Add(time.Hour)
	require.True(t, engine.unchangedFor(session{path: "0"}, "v", time.Hour))
}

// TestCompletionConflictReplaysCurrentJournal interrupts completion with a
// concurrent journal update for the same transaction, not a completed commit.
func TestCompletionConflictReplaysCurrentJournal(t *testing.T) {
	ctx, server := t.Context(), seedServer(t)
	other := newClient(t, server, patientOptions, nil)
	changed := false
	server.Fault = func(ctx context.Context, call fileiotest.Call) error {
		if changed || call.Applied || !strings.Contains(call.Content, `"state":"idle"`) {
			return nil
		}
		changed = true
		target := session{project: testProject, name: testSession, path: call.Path}
		current, version, err := other.readControl(ctx, target)
		require.NoError(t, err)
		require.Equal(t, stateCommitted, current.State)
		record, err := txn.Decode(current.Journal, testProject)
		require.NoError(t, err)
		// An ordinary writer changes the log. A helper records where to append
		// now, but stops before replay, leaving the same transaction committed.
		const logPath = testRoot + "log"
		require.NoError(t, other.Write(ctx, testProject, logPath, "foreign\n", storage.WriteModeTruncate, 0))
		info, logVersion, err := other.store.StatVersion(ctx, testProject, logPath)
		require.NoError(t, err)
		moved := false
		for i := range record.Changes {
			change := &record.Changes[i]
			if change.Path == logPath {
				require.Equal(t, txn.KindAppend, change.Kind)
				change.BaseExists, change.BaseVersion, change.BaseSize = info.Exists, logVersion, info.SizeBytes
				moved = true
			}
		}
		require.True(t, moved)
		return other.updateJournal(ctx, target, current, version, record)
	}
	require.NoError(t, transfer(ctx, newClient(t, server, patientOptions, nil), "one"))
	require.True(t, changed)
	require.Equal(t, stateIdle, controlState(t, server).State)
	require.Equal(t, "foreign\none\n", server.Snapshot(testProject, testRoot)[testRoot+"log"])
	require.Equal(t, "zero\none\n", server.Snapshot(testProject, testRoot)[testRoot+"marks"])
}
