package local

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	memorystorage "github.com/Laisky/go-utils/v7/agents/memory/storage"
)

// TestViewMatchesOrdinaryOperations runs the same random operations directly on
// one root and through transactions on another. Every result, and the files
// after every commit, must agree.
func TestViewMatchesOrdinaryOperations(t *testing.T) {
	names := []string{"a", "b", "dir/a", "dir/b", "dir/sub/c"}
	modes := []memorystorage.WriteMode{
		memorystorage.WriteModeAppend, memorystorage.WriteModeOverwrite, memorystorage.WriteModeTruncate,
	}
	ctx := t.Context()
	for seed := range uint64(40) {
		random := rand.New(rand.NewPCG(seed, 7))
		directRoot, stagedRoot := t.TempDir(), t.TempDir()
		direct, staged := openTest(t, directRoot), openTest(t, stagedRoot)
		for range 6 {
			require.NoError(t, staged.Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
				for step := range 12 {
					where := fmt.Sprintf("seed %d step %d", seed, step)
					target := txnRoot + names[random.IntN(len(names))]
					switch random.IntN(5) {
					case 0, 1:
						body, offset := strings.Repeat(string(rune('a'+random.IntN(26))), random.IntN(6)), int64(random.IntN(8))
						mode := modes[random.IntN(len(modes))]
						before, err := direct.Stat(ctx, txnProject, target)
						require.NoError(t, err)
						want := direct.Write(ctx, txnProject, target, body, mode, offset)
						got := view.Write(ctx, txnProject, target, body, mode, offset)
						require.Equal(t, want == nil, got == nil, where)
						if want != nil && !before.Exists {
							// The direct engine creates an empty file before it rejects an
							// out-of-range offset. The view must fail without any effect.
							require.NoError(t, direct.Delete(ctx, txnProject, target, false))
							info, err := view.Stat(ctx, txnProject, target)
							require.NoError(t, err)
							require.False(t, info.Exists, where)
						}
					case 2:
						require.NoError(t, direct.Delete(ctx, txnProject, target, false), where)
						require.NoError(t, view.Delete(ctx, txnProject, target, false), where)
					case 3:
						offset, length := int64(random.IntN(6)), int64(random.IntN(8)-1)
						want, wantErr := direct.Read(ctx, txnProject, target, offset, length)
						got, gotErr := view.Read(ctx, txnProject, target, offset, length)
						require.Equal(t, wantErr == nil, gotErr == nil, where)
						require.Equal(t, want, got, where)
					case 4:
						require.Equal(t, listFiles(t, direct), listFiles(t, view), where)
					}
					want, err := direct.Stat(ctx, txnProject, target)
					require.NoError(t, err)
					got, err := view.Stat(ctx, txnProject, target)
					require.NoError(t, err)
					want.UpdatedAt, got.UpdatedAt = "", ""
					require.Equal(t, want, got, where)
				}
				return nil
			}))
			require.Equal(t, listFiles(t, direct), listFiles(t, staged))
			for name, body := range tree(t, directRoot) {
				if body != "/" && !strings.HasPrefix(name, controlRoot) {
					require.Equal(t, body, tree(t, stagedRoot)[name], name)
				}
			}
		}
	}
}

// listFiles returns the sizes of all listed files; emptied directories may differ.
func listFiles(t *testing.T, engine memorystorage.Engine) map[string]int64 {
	t.Helper()
	entries, more, err := engine.List(t.Context(), txnProject, "/memory", 10, 1000)
	require.NoError(t, err)
	require.False(t, more)
	found := map[string]int64{}
	for _, entry := range entries {
		if entry.Type == memorystorage.FileTypeFile {
			found[entry.Path] = entry.SizeBytes
		}
	}
	return found
}

// TestViewListAndSearch bounds merged listings and omits stale search results.
func TestViewListAndSearch(t *testing.T) {
	ctx := t.Context()
	engine := openTest(t, seedRoot(t))
	require.NoError(t, engine.Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
		require.NoError(t, view.Write(ctx, txnProject, txnRoot+"new/x/y", "zero", memorystorage.WriteModeTruncate, 0))
		require.NoError(t, view.Write(ctx, txnProject, txnRoot+"log", "changed", memorystorage.WriteModeTruncate, 0))
		entries, more, err := view.List(ctx, txnProject, "/memory/s", 1, 10)
		require.NoError(t, err)
		require.False(t, more)
		found := map[string]memorystorage.FileType{}
		for _, entry := range entries {
			found[entry.Path] = entry.Type
		}
		require.Equal(t, map[string]memorystorage.FileType{
			"/memory/s/deep": memorystorage.FileTypeDirectory, "/memory/s/new": memorystorage.FileTypeDirectory,
			"/memory/s/latest": memorystorage.FileTypeFile, "/memory/s/log": memorystorage.FileTypeFile,
			"/memory/s/old": memorystorage.FileTypeFile,
		}, found)
		entries, more, err = view.List(ctx, txnProject, "/memory/s", 1, 2)
		require.NoError(t, err)
		require.True(t, more)
		require.Len(t, entries, 2)
		chunks, err := view.Search(ctx, txnProject, "zero", "/memory/s", 10)
		require.NoError(t, err)
		for _, chunk := range chunks {
			require.NotEqual(t, "/memory/s/log", chunk.FilePath)
		}
		require.NotEmpty(t, chunks)
		return nil
	}))
}
