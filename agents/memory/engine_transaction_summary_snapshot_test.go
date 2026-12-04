package memory

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	storage "github.com/Laisky/go-utils/v6/agents/memory/storage"
)

// TestTransactionalSummarySnapshotMetadata covers the public directory summary
// path: reading an existing abstract and committing another session's turn both
// preserve the abstract's filesystem-derived timestamp.
func TestTransactionalSummarySnapshotMetadata(t *testing.T) {
	root := t.TempDir()
	backend := newDefaultLocal(t, root)
	require.NoError(t, backend.Write(t.Context(), recoveryProject, "/memory/other/.abstract", "existing abstract", storage.WriteModeTruncate, 0))
	past := time.Date(2020, time.January, 2, 3, 4, 5, 0, time.UTC)
	abstract := filepath.Join(root, recoveryProject, "memory", "other", ".abstract")
	require.NoError(t, os.Chtimes(abstract, past, past))
	engine, err := NewEngine(backend, recoveryConfig())
	require.NoError(t, err)
	before, err := engine.ListDirWithAbstract(t.Context(), recoveryProject, "other", "", 1, 10)
	require.NoError(t, err)
	require.Len(t, before, 1)
	require.Equal(t, past.Format(time.RFC3339), before[0].UpdatedAt)
	require.NoError(t, engine.AfterTurn(t.Context(), recoveryInput("one")))
	after, err := engine.ListDirWithAbstract(t.Context(), recoveryProject, "other", "", 1, 10)
	require.NoError(t, err)
	require.Equal(t, before, after, "unrelated session writes cannot refresh summary timestamps")
}
