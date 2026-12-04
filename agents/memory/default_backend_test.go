package memory

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v7/agents/files"
	"github.com/Laisky/go-utils/v7/agents/internal/fileiotest"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/fault"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/remote"
	storageengine "github.com/Laisky/go-utils/v7/agents/memory/storage"
	"github.com/Laisky/go-utils/v7/agents/memory/storage/atomicfiles"
	"github.com/Laisky/go-utils/v7/agents/memory/storage/mcp"
)

// errBackendFault is returned by injected storage faults.
var errBackendFault = errors.New("injected backend fault")

// TestDefaultLocalFaultAtEveryStep fails every storage step of a real turn once,
// through the public API. Whatever the result, independent engines must see all
// of the turn or none of it, and one retry must leave exactly one logical turn.
func TestDefaultLocalFaultAtEveryStep(t *testing.T) {
	for at := 0; ; at++ {
		root, fired, count := t.TempDir(), "", -1
		seed, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
		require.NoError(t, err)
		require.NoError(t, seed.AfterTurn(t.Context(), recoveryInput("one")))
		ctx := fault.With(t.Context(), func(step, target string) error {
			if count++; count == at {
				fired = step + " " + target
				return errBackendFault
			}
			return nil
		})
		engine, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
		require.NoError(t, err)
		err = engine.AfterTurn(ctx, recoveryInput("two"))
		if fired == "" {
			require.NoError(t, err)
			require.Greater(t, at, 20, "the faults must cover the whole turn")
			return
		}
		// A failed telemetry write is ignored. A commit that could not start or be
		// published is tried again without telemetry, so one such failure is recovered.
		recovered := strings.HasSuffix(fired, metaMetricsPath(recoverySession)) ||
			strings.HasSuffix(fired, ".journal.tmp") || strings.HasPrefix(fired, "publish ") ||
			strings.HasPrefix(fired, "inspect ")
		require.Equalf(t, recovered, err == nil, "fault at %s: %v", fired, err)
		if _, published := storageengine.PublishedCommit(err); published || recovered {
			requireRecoveredState(t, newDefaultLocal(t, root), "one", "two")
		} else {
			requireRecoveredState(t, newDefaultLocal(t, root), "one")
		}
		retry, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
		require.NoError(t, err)
		require.NoError(t, retry.AfterTurn(t.Context(), recoveryInput("two")))
		requireRecoveredState(t, newDefaultLocal(t, root), "one", "two")
	}
}

// newFastMCP is the engine that NewEngine builds for MCP storage, with short waits.
func newFastMCP(t *testing.T, server files.ToolCaller) *StandardEngine {
	t.Helper()
	store, err := files.NewMCPStorage(files.MCPStorageConfig{
		Caller: server, RetryDelays: []time.Duration{time.Millisecond},
	})
	require.NoError(t, err)
	engine, err := NewEngine(store, recoveryConfig())
	require.NoError(t, err)
	require.IsType(t, &atomicfiles.Engine{}, engine.storage, "ordinary MCP storage must get transactions")
	engine.storage = remote.New(store, remote.Options{Lease: 200 * time.Millisecond, Grace: 10 * time.Millisecond})
	return engine
}

// TestDefaultMCPMutationFaults makes each server mutation of a real turn fail in
// three ways: rejected before it is applied, applied with a lost response, and
// applied just before the client dies. One retry by a new client must leave
// exactly one logical turn.
func TestDefaultMCPMutationFaults(t *testing.T) {
	for _, mode := range []string{"before", "lost", "death"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			for at := 1; ; at++ {
				server := fileiotest.New()
				require.NoError(t, newFastMCP(t, server).AfterTurn(t.Context(), recoveryInput("one")))
				var mu sync.Mutex
				count, fired, dead := 0, false, false
				server.Fault = func(_ context.Context, call fileiotest.Call) error {
					mu.Lock()
					defer mu.Unlock()
					if dead {
						return errBackendFault
					}
					mutation := call.Tool == "file_write" || call.Tool == "file_delete"
					if !mutation || call.Applied == (mode == "before") {
						return nil
					}
					if count++; count != at {
						return nil
					}
					fired, dead = true, mode == "death"
					if dead {
						return errBackendFault
					}
					return fileiotest.LostAcknowledgement()
				}
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				err := newFastMCP(t, server).AfterTurn(ctx, recoveryInput("two"))
				mu.Lock()
				done := !fired
				dead = false
				mu.Unlock()
				server.Fault = nil
				if done {
					require.NoError(t, err)
					require.Greater(t, at, 10, "the faults must cover the whole turn")
					cancel()
					return
				}
				require.NoError(t, newFastMCP(t, server).AfterTurn(ctx, recoveryInput("two")))
				cancel()
				require.Empty(t, recoveryStateProblems(t, newFastMCP(t, server), []string{"one", "two"}))
			}
		})
	}
}

// archiveFaultBackend returns damaged archives, as a lossy backend would.
type archiveFaultBackend struct {
	storageengine.TransactionalEngine
}

// TransactionOwner opts in: this wrapper overrides Transaction and its view.
func (backend archiveFaultBackend) TransactionOwner() storageengine.Engine { return backend }

// Transaction wraps each view with archive damage.
func (backend archiveFaultBackend) Transaction(
	ctx context.Context, project, session string, fn func(storageengine.Engine) error,
) error {
	return backend.TransactionalEngine.Transaction(ctx, project, session, func(view storageengine.Engine) error {
		return fn(archiveFaultView{view})
	})
}

type archiveFaultView struct{ storageengine.Engine }

// Read damages archive contents only.
func (view archiveFaultView) Read(
	ctx context.Context, project, path string, offset, length int64,
) (string, error) {
	body, err := view.Engine.Read(ctx, project, path, offset, length)
	if strings.Contains(path, "/events/archive/") {
		body = "damaged"
	}
	return body, err
}

// TestDefaultMaintenanceKeepsIndependentProgress requires transactional
// maintenance to keep the raw shard, yet still remove expired facts and refresh
// summaries, when an archive cannot be verified. It also covers binary archives
// on text-only MCP storage, and successful controls.
func TestDefaultMaintenanceKeepsIndependentProgress(t *testing.T) {
	now := recoveryTime
	for name, test := range map[string]struct {
		open    func(t *testing.T) storageengine.Engine
		format  ArchiveFormat
		archive bool
	}{
		"local": {func(t *testing.T) storageengine.Engine { return newDefaultLocal(t, t.TempDir()) }, ArchiveFormatZstd, true},
		"local damaged": {func(t *testing.T) storageengine.Engine {
			return archiveFaultBackend{newDefaultLocal(t, t.TempDir()).(storageengine.TransactionalEngine)}
		}, ArchiveFormatZstd, false},
		"mcp portable": {func(t *testing.T) storageengine.Engine { return newDefaultMCP(t, fileiotest.New()) }, ArchiveFormatZstdBase64V1, true},
		"mcp binary":   {func(t *testing.T) storageengine.Engine { return newDefaultMCP(t, fileiotest.New()) }, ArchiveFormatZstd, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, backend := t.Context(), test.open(t)
			raw, tier := rawLogShardPath("s", now.AddDate(0, 0, -2)), tierFactsShardPath("s", memoryTierL1, now)
			const event = "{\"id\":\"old\",\"summary\":\"世界\"}\n"
			facts, err := marshalFacts([]MemoryFact{
				{ID: "expired", FactID: "expired", Tier: memoryTierL1, ExpiresAt: now.Add(-time.Hour).Format(time.RFC3339)},
				{ID: "active", FactID: "active", Tier: memoryTierL1, ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)},
			})
			require.NoError(t, err)
			overview := sessionBasePath("s") + "/.overview"
			for path, body := range map[string]string{raw: event, tier: facts, overview: "stale"} {
				require.NoError(t, backend.Write(ctx, "demo", path, body, storageengine.WriteModeTruncate, 0))
			}
			engine, err := NewEngine(backend, Config{TimeNow: func() time.Time { return now }, ArchiveFormat: test.format})
			require.NoError(t, err)
			err = engine.RunMaintenance(ctx, "demo", "s")
			meta, metaErr := engine.loadMeta(ctx, "demo", "s")
			require.NoError(t, metaErr)
			info, statErr := backend.Stat(ctx, "demo", raw)
			require.NoError(t, statErr)
			if test.archive {
				require.NoError(t, err)
				require.False(t, info.Exists)
				require.NotEmpty(t, meta.LastMaintenanceAt)
			} else {
				require.ErrorContains(t, err, "archive raw shards")
				body, readErr := backend.Read(ctx, "demo", raw, 0, -1)
				require.NoError(t, readErr)
				require.Equal(t, event, body)
				require.Empty(t, meta.LastMaintenanceAt)
			}
			body, err := backend.Read(ctx, "demo", tier, 0, -1)
			require.NoError(t, err)
			require.NotContains(t, body, "\"id\":\"expired\"")
			require.Contains(t, body, "\"id\":\"active\"")
			body, err = backend.Read(ctx, "demo", overview, 0, -1)
			require.NoError(t, err)
			require.NotEqual(t, "stale", body)
		})
	}
}

// TestDefaultLocalLegacyFixture opens a storage tree written only by the v6
// release that preceded transactions. testdata/legacy_session_v6.json is
// immutable: never regenerate it with newer code. Nothing may change until the
// first new turn, which must keep every old record.
func TestDefaultLocalLegacyFixture(t *testing.T) {
	encoded, err := os.ReadFile(filepath.Join("testdata", "legacy_session_v6.json"))
	require.NoError(t, err)
	var fixture map[string][]byte
	require.NoError(t, json.Unmarshal(encoded, &fixture))
	root := t.TempDir()
	for path, body := range fixture {
		name := filepath.Join(root, recoveryProject, filepath.FromSlash(path))
		require.NoError(t, os.MkdirAll(filepath.Dir(name), 0o700))
		require.NoError(t, os.WriteFile(name, body, 0o600))
	}
	load := func() map[string][]byte {
		found := map[string][]byte{}
		project := filepath.Join(root, recoveryProject)
		require.NoError(t, filepath.WalkDir(project, func(name string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			body, err := os.ReadFile(name)
			found[filepath.ToSlash(strings.TrimPrefix(name, project))] = body
			return err
		}))
		return found
	}
	conf := recoveryConfig()
	conf.TimeNow = func() time.Time { return recoveryTime.AddDate(0, 0, 3) }
	engine, err := NewEngine(newDefaultLocal(t, root), conf)
	require.NoError(t, err)
	_, err = engine.ListDirWithAbstract(t.Context(), recoveryProject, recoverySession, "", 1, 10)
	require.NoError(t, err)
	require.NoError(t, engine.AfterTurn(t.Context(), recoveryInput("two")), "a turn persisted by v6 stays processed")
	require.Equal(t, fixture, load())

	out, err := engine.BeforeTurn(t.Context(), BeforeTurnInput{
		Project: recoveryProject, SessionID: recoverySession, TurnID: "three", CurrentInput: recoveryInput("three").InputItems,
	})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"one", "two"}, out.RecallFactIDs)
	require.NoError(t, engine.AfterTurn(t.Context(), recoveryInput("three")))
	meta, err := engine.loadMeta(t.Context(), recoveryProject, recoverySession)
	require.NoError(t, err)
	require.Equal(t, []string{"one", "two", "three"}, meta.ProcessedTurnIDs)
	after := load()
	for path, body := range fixture {
		if strings.HasSuffix(path, ".jsonl") {
			require.Truef(t, strings.HasPrefix(string(after[path]), string(body)), "%s lost old records", path)
		} else if strings.Contains(path, "/events/archive/") {
			require.Equal(t, body, after[path])
		}
	}
}

// TestTurnExtractionKeepsNewerFacts drops only model decisions about facts that
// changed after the model's snapshot.
func TestTurnExtractionKeepsNewerFacts(t *testing.T) {
	fact := func(id, key, value string) MemoryFact { return MemoryFact{FactID: id, Key: key, Value: value} }
	index := func(facts ...MemoryFact) map[string]MemoryFact {
		active := map[string]MemoryFact{}
		for _, item := range facts {
			active[factIdentity(item)] = item
		}
		return active
	}
	same, changed, removed := fact("same", "k", "1"), fact("changed", "k", "1"), fact("removed", "k", "1")
	extraction := turnExtraction{
		facts: index(same, changed, removed),
		result: HeuristicFactResult{
			UpdatedFacts: []MemoryFact{
				fact("SAME", "K", "2"), fact("changed", "k", "2"), fact("removed", "k", "2"),
				fact("added", "k", "2"), fact("new", "k", "2"),
			},
			DeletedFactIDs: []string{"same", "changed", "removed", "added", "grown", "missing"},
		},
	}
	require.Equal(t, extraction.result, extraction.resultFor(index(same, changed, removed)))
	valid := extraction.resultFor(index(same, fact("changed", "k", "newer"), fact("added", "k", "newer"), fact("grown", "k", "newer")))
	require.Equal(t, []MemoryFact{fact("SAME", "K", "2"), fact("new", "k", "2")}, valid.UpdatedFacts)
	require.Equal(t, []string{"same", "missing"}, valid.DeletedFactIDs)
}

// TestNewEngineTransactionSelection keeps custom storage working, uses versioned
// storage automatically, and never falls back once a transaction has started.
func TestNewEngineTransactionSelection(t *testing.T) {
	custom := newMemoryStorageMock()
	engine, err := NewEngine(custom, recoveryConfig())
	require.NoError(t, err)
	require.Same(t, custom, engine.storage)
	require.NoError(t, engine.AfterTurn(t.Context(), recoveryInput("one")))

	store, err := mcp.NewEngine(t.Context(), mcp.Config{Caller: fileiotest.New()})
	require.NoError(t, err)
	typed, ok := store.(files.Storage)
	require.True(t, ok)
	engine, err = NewEngine(storageengine.FromFilesStorage(typed), recoveryConfig())
	require.NoError(t, err)
	require.IsType(t, &atomicfiles.Engine{}, engine.storage)

	for _, started := range []bool{false, true} {
		t.Run(fmt.Sprintf("started_%t", started), func(t *testing.T) {
			backend := &admissionTransactionBackend{Engine: newMemoryStorageMock()}
			calls := 0
			backend.enter = func(context.Context) error {
				if started {
					return nil
				}
				return errors.WithStack(storageengine.ErrTransactionsUnsupported)
			}
			engine, err := NewEngine(backend, recoveryConfig())
			require.NoError(t, err)
			err = engine.atomically(t.Context(), recoveryProject, recoverySession, func(bound *StandardEngine) error {
				calls++
				require.Equal(t, started, bound.inTransaction())
				if started {
					return errors.WithStack(storageengine.ErrTransactionsUnsupported)
				}
				return nil
			})
			require.Equal(t, started, err != nil)
			require.Equal(t, 1, calls)
		})
	}
}

// TestDefaultUnversionedMCPCompatibility keeps the historical behavior of an
// older FileIO server, without storing any protocol state on it.
func TestDefaultUnversionedMCPCompatibility(t *testing.T) {
	server := fileiotest.New()
	server.Unversioned = true
	engine, err := NewEngine(newDefaultMCP(t, server), recoveryConfig())
	require.NoError(t, err)
	for range 2 {
		require.NoError(t, engine.AfterTurn(t.Context(), recoveryInput("one")))
	}
	require.Empty(t, recoveryStateProblems(t, engine, []string{"one"}))
	for path := range server.Snapshot(recoveryProject, "/") {
		require.True(t, strings.HasPrefix(path, sessionBasePath(recoverySession)+"/"), path)
	}
}
