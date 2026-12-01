package memory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v6/agents/internal/fileiotest"
	storageengine "github.com/Laisky/go-utils/v6/agents/memory/storage"
	"github.com/Laisky/go-utils/v6/agents/memory/storage/local"
	"github.com/Laisky/go-utils/v6/agents/memory/storage/mcp"
)

// newDefaultLocal opens the ordinary local backend on an existing configured root.
func newDefaultLocal(t *testing.T, root string) storageengine.Engine {
	t.Helper()
	backend, err := local.NewEngine(local.Config{RootDir: root})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, backend.Close()) })
	return backend
}

// newDefaultMCP opens the ordinary MCP backend over a FileIO test server.
func newDefaultMCP(t *testing.T, server *fileiotest.Server) storageengine.Engine {
	t.Helper()
	backend, err := mcp.NewEngine(context.Background(), mcp.Config{
		Caller: server, RetryDelays: []time.Duration{time.Millisecond},
	})
	require.NoError(t, err)
	return backend
}

// requireRecoveredState compares the complete persisted state with the oracle.
func requireRecoveredState(t *testing.T, backend storageengine.Engine, turns ...string) {
	t.Helper()
	reader, err := NewEngine(backend, recoveryConfig())
	require.NoError(t, err)
	require.Empty(t, recoveryStateProblems(t, reader, turns))
}

// TestDefaultLocalPartialFailureRetry uses a real permission failure in the
// middle of a turn, through the default constructors, then retries it.
func TestDefaultLocalPartialFailureRetry(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a real permission failure as a nonroot user")
	}
	ctx, root := t.Context(), t.TempDir()
	engine, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
	require.NoError(t, err)
	require.NoError(t, engine.AfterTurn(ctx, recoveryInput("one")))
	blocked := filepath.Join(root, recoveryProject, filepath.FromSlash(runtimeContextPath(recoverySession)))
	require.NoError(t, os.Chmod(blocked, 0o400))
	require.ErrorIs(t, engine.AfterTurn(ctx, recoveryInput("two")), os.ErrPermission)
	require.NoError(t, os.Chmod(blocked, 0o600))

	requireRecoveredState(t, newDefaultLocal(t, root), "one")
	retry, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
	require.NoError(t, err)
	require.NoError(t, retry.AfterTurn(ctx, recoveryInput("two")))
	requireRecoveredState(t, newDefaultLocal(t, root), "one", "two")
}

// TestDefaultBackendsConcurrentTurns requires independent engines and backend
// handles to keep every distinct turn and apply repeated turns exactly once.
func TestDefaultBackendsConcurrentTurns(t *testing.T) {
	root, server := t.TempDir(), fileiotest.New()
	for name, open := range map[string]func() storageengine.Engine{
		"local": func() storageengine.Engine { return newDefaultLocal(t, root) },
		"mcp":   func() storageengine.Engine { return newDefaultMCP(t, server) },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			const distinct = 6
			turns := make([]string, 0, distinct)
			errs := make([]error, 2*distinct)
			start := make(chan struct{})
			var group sync.WaitGroup
			for i := range 2 * distinct {
				turn := fmt.Sprintf("turn-%d", i%distinct)
				if i < distinct {
					turns = append(turns, turn)
				}
				engine, err := NewEngine(open(), recoveryConfig())
				require.NoError(t, err)
				group.Go(func() {
					<-start
					errs[i] = engine.AfterTurn(ctx, recoveryInput(turn))
				})
			}
			close(start)
			group.Wait()
			for _, err := range errs {
				require.NoError(t, err)
			}
			requireRecoveredState(t, open(), turns...)
		})
	}
}

// TestDefaultMCPFirstTurn requires an empty session to work end to end against
// the deployed protocol, including recall from directories that do not exist.
func TestDefaultMCPFirstTurn(t *testing.T) {
	ctx, server := t.Context(), fileiotest.New()
	engine, err := NewEngine(newDefaultMCP(t, server), recoveryConfig())
	require.NoError(t, err)
	_, err = engine.BeforeTurn(ctx, BeforeTurnInput{
		Project: recoveryProject, SessionID: recoverySession, TurnID: "one", CurrentInput: recoveryInput("one").InputItems,
	})
	require.NoError(t, err)
	require.NoError(t, engine.AfterTurn(ctx, recoveryInput("one")))
	requireRecoveredState(t, newDefaultMCP(t, server), "one")
}

// TestDefaultTurnHeuristicDoesNotBlockSession requires a slow model-assisted
// extraction not to delay other operations of the same session, and two turns
// prepared from the same snapshot to both be preserved.
func TestDefaultTurnHeuristicDoesNotBlockSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	root := t.TempDir()
	seed, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
	require.NoError(t, err)
	require.NoError(t, seed.AfterTurn(ctx, recoveryInput("one")))

	blocker := &blockingTurnHeuristic{entered: make(chan struct{}), release: make(chan struct{})}
	conf := recoveryConfig()
	conf.HeuristicClient = blocker
	slow, err := NewEngine(newDefaultLocal(t, root), conf)
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- slow.AfterTurn(ctx, recoveryInput("two")) }()
	select {
	case <-blocker.entered:
	case <-ctx.Done():
		require.FailNow(t, "heuristic was not reached")
	}
	quick, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	_, beforeErr := seed.BeforeTurn(quick, BeforeTurnInput{
		Project: recoveryProject, SessionID: recoverySession, TurnID: "three", CurrentInput: recoveryInput("three").InputItems,
	})
	afterErr := seed.AfterTurn(quick, recoveryInput("three"))
	close(blocker.release)
	require.NoError(t, beforeErr, "recall must not wait for another turn's model call")
	require.NoError(t, afterErr, "persistence must not wait for another turn's model call")
	require.NoError(t, <-done)
	meta, err := seed.loadMeta(ctx, recoveryProject, recoverySession)
	require.NoError(t, err)
	require.Equal(t, []string{"one", "three", "two"}, meta.ProcessedTurnIDs)
	index, err := seed.loadActiveFactsIndex(ctx, recoveryProject, recoverySession)
	require.NoError(t, err)
	require.Len(t, index.Facts, 3)
}
