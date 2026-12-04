package memory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	storageengine "github.com/Laisky/go-utils/v7/agents/memory/storage"
	"github.com/Laisky/go-utils/v7/agents/memory/storage/local"
)

// TestOpenTransactionBlocksOnlyItsSession keeps one transaction open. Turns of
// other sessions and projects on the same root are saved meanwhile, also through
// another backend instance. A turn of the same session has to wait.
func TestOpenTransactionBlocksOnlyItsSession(t *testing.T) {
	root := t.TempDir()
	holder, ok := newDefaultLocal(t, root).(storageengine.TransactionalEngine)
	require.True(t, ok)
	engine, err := NewEngine(newDefaultLocal(t, root), recoveryConfig())
	require.NoError(t, err)
	save := func(ctx context.Context, project, session string) error {
		input := recoveryInput("one")
		input.Project, input.SessionID = project, session
		return engine.AfterTurn(ctx, input)
	}

	require.NoError(t, holder.Transaction(t.Context(), recoveryProject, recoverySession,
		func(storageengine.Engine) error {
			// The transaction cannot end before these calls return. If they waited
			// for it, they would fail after the maximum lock wait.
			require.NoError(t, save(t.Context(), recoveryProject, "other"))
			require.NoError(t, save(t.Context(), "other", recoverySession))
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			require.ErrorIs(t, save(ctx, recoveryProject, recoverySession), context.DeadlineExceeded)
			return nil
		}))
	require.NoError(t, save(t.Context(), recoveryProject, recoverySession))
}

// BenchmarkAfterTurnWithUnrelatedData shows that the cost of a turn does not
// depend on the amount of data in other projects of the same root.
func BenchmarkAfterTurnWithUnrelatedData(b *testing.B) {
	for _, megabytes := range []int{0, 64} {
		b.Run(fmt.Sprintf("%dMiB", megabytes), func(b *testing.B) {
			root := b.TempDir()
			dir := filepath.Join(root, "unrelated", "memory", "s")
			require.NoError(b, os.MkdirAll(dir, 0o700))
			for index := range megabytes {
				name := filepath.Join(dir, fmt.Sprintf("%d.jsonl", index))
				require.NoError(b, os.WriteFile(name, make([]byte, 1<<20), 0o600))
			}
			backend, err := local.NewEngine(local.Config{RootDir: root})
			require.NoError(b, err)
			b.Cleanup(func() { require.NoError(b, backend.Close()) })
			engine, err := NewEngine(backend, recoveryConfig())
			require.NoError(b, err)
			for turn := 0; b.Loop(); turn++ {
				// Each turn uses a new session, so its own history stays equally small.
				input := recoveryInput("one")
				input.SessionID = fmt.Sprintf("s%d", turn)
				require.NoError(b, engine.AfterTurn(b.Context(), input))
			}
		})
	}
}
