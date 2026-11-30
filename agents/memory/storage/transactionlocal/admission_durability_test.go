//go:build linux

package transactionlocal

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v6/agents/memory/storage"
	"github.com/Laisky/go-utils/v6/agents/memory/storage/local"
)

// TestVisibleReplayRequiresDurability covers first and subsequent publications.
func TestVisibleReplayRequiresDurability(t *testing.T) {
	for _, prior := range []bool{false, true} {
		label := "first"
		if prior {
			label = "subsequent"
		}
		t.Run(label, func(t *testing.T) {
			engine := newTestEngine(t)
			ctx := t.Context()
			if prior {
				require.NoError(t, engine.Write(ctx, "p", "/turns", "previous\n", storage.WriteModeAppend, 0))
			}
			injected := os.ErrPermission
			engine.commitSync = func(string) error { return injected }
			err := engine.Transaction(ctx, "p", "s", func(view storage.Engine) error {
				if err := view.Write(ctx, "p", "/turns", "current\n", storage.WriteModeAppend, 0); err != nil {
					return err
				}
				return view.Write(ctx, "p", "/processed", "current", storage.WriteModeTruncate, 0)
			})
			require.ErrorIs(t, err, injected)
			outcome, ok := storage.PublishedCommit(err)
			require.True(t, ok)
			require.Equal(t, storage.CommitOutcomeUncertain, outcome)
			active, err := engine.current()
			require.NoError(t, err)
			independent, err := NewEngine(local.Config{RootDir: engine.root})
			require.NoError(t, err)
			barriers := 0
			independent.commitSync = func(string) error { barriers++; return injected }
			replay := func(view storage.Engine) error {
				marker, err := view.Read(ctx, "p", "/processed", 0, -1)
				require.NoError(t, err)
				require.Equal(t, "current", marker)
				return nil
			}
			// Reads may observe a complete snapshot without certifying its durability.
			require.NoError(t, independent.ReadTransaction(ctx, "p", "s", replay))
			require.Zero(t, barriers)
			err = independent.Transaction(ctx, "p", "s", replay)
			require.ErrorIs(t, err, injected)
			outcome, ok = storage.PublishedCommit(err)
			require.True(t, ok)
			require.Equal(t, storage.CommitOutcomeUncertain, outcome)
			independent.commitSync = func(path string) error { barriers++; return syncDirectory(path) }
			require.NoError(t, independent.Transaction(ctx, "p", "s", replay))
			require.Equal(t, 2, barriers)
			after, err := independent.current()
			require.NoError(t, err)
			require.Equal(t, active, after)
			want := "current\n"
			if prior {
				want = "previous\n" + want
			}
			text, err := independent.Read(ctx, "p", "/turns", 0, -1)
			require.NoError(t, err)
			require.Equal(t, want, text)
		})
	}
}

// TestEmptyReadDoesNotChangeLayout checks the shared namespace while a reader is active.
func TestEmptyReadDoesNotChangeLayout(t *testing.T) {
	engine := newTestEngine(t)
	ctx := t.Context()
	require.NoError(t, engine.ReadTransaction(ctx, "p", "s", func(view storage.Engine) error {
		entries, more, err := view.List(ctx, "p", "/", 1, 10)
		require.NoError(t, err)
		require.False(t, more)
		require.Empty(t, entries)
		root, err := os.ReadDir(engine.root)
		require.NoError(t, err)
		require.Len(t, root, 1)
		require.Equal(t, "lock", root[0].Name())
		_, err = NewEngine(local.Config{RootDir: engine.root})
		return err
	}))
}

// TestNewEngineLayoutWaitIsBounded holds an independent exclusive handle past the default admission deadline.
func TestNewEngineLayoutWaitIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("exercises real constructor deadline")
	}
	engine := newTestEngine(t)
	lock, err := engine.acquire(t.Context())
	require.NoError(t, err)
	defer func() {
		if lock != nil {
			_ = lock.Close()
		}
	}()
	result := make(chan error, 1)
	go func() {
		_, err := NewEngine(local.Config{RootDir: engine.root})
		result <- err
	}()
	select {
	case err := <-result:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(8 * time.Second):
		t.Fatal("constructor did not return while writer held the lock")
	}
	require.NoError(t, lock.Close())
	lock = nil
	_, err = NewEngine(local.Config{RootDir: engine.root})
	require.NoError(t, err)
}
