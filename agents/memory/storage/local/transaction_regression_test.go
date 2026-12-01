package local

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v6/agents/memory/internal/fault"
	memorystorage "github.com/Laisky/go-utils/v6/agents/memory/storage"
)

// TestFileDirectoryConflictIsRejected covers orders of changes that would leave
// one path as both a file and a directory. Such a commit could never be applied,
// and would block the whole session.
func TestFileDirectoryConflictIsRejected(t *testing.T) {
	type step struct {
		name   string
		remove bool
	}
	for name, steps := range map[string][]step{
		"recreate child":  {{"a/b", false}, {"a/b", true}, {"a", false}, {"a/b", false}},
		"recreate parent": {{"a", false}, {"a", true}, {"a/b", false}, {"a", false}},
		"cached parent":   {{"a/b", false}, {"a/b", true}, {"a", false}, {"a/c", false}},
		"stored file":     {{"log", true}, {"log/a", false}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, root := t.Context(), seedRoot(t)
			err := openTest(t, root).Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
				for _, change := range steps {
					var err error
					if change.remove {
						err = view.Delete(ctx, txnProject, txnRoot+change.name, false)
					} else {
						err = view.Write(ctx, txnProject, txnRoot+change.name, "x", memorystorage.WriteModeTruncate, 0)
					}
					if err != nil {
						return err
					}
				}
				return nil
			})
			require.ErrorContains(t, err, "transaction already uses")
			_, published := memorystorage.PublishedCommit(err)
			require.False(t, published)
			require.Equal(t, stateBefore(), tree(t, filepath.Join(root, txnProject)))
			require.NoError(t, changeAll(ctx, openTest(t, root), "one"), "the session must stay usable")
		})
	}
}

// commitHalfApplied leaves a committed transaction with one of two files applied.
func commitHalfApplied(t *testing.T, root, session string) {
	t.Helper()
	applied := 0
	ctx := fault.With(t.Context(), func(step, _ string) error {
		if step == "apply" {
			if applied++; applied == 2 {
				return errInjected
			}
		}
		return nil
	})
	err := openTest(t, root).Transaction(ctx, txnProject, session, func(view memorystorage.Engine) error {
		for _, name := range []string{"first", "second"} {
			target := "/memory/" + session + "/" + name
			if err := view.Write(ctx, txnProject, target, "needle", memorystorage.WriteModeTruncate, 0); err != nil {
				return err
			}
		}
		return nil
	})
	outcome, published := memorystorage.PublishedCommit(err)
	require.True(t, published)
	require.Equal(t, memorystorage.CommitOutcomeDurable, outcome)
}

// TestProjectWideReadsFinishPendingCommits never lists or finds half of a commit,
// in several sessions, inside and outside of a transaction.
func TestProjectWideReadsFinishPendingCommits(t *testing.T) {
	for _, prefix := range []string{"/memory", "/", ""} {
		for _, operation := range []string{"list", "search", "view list", "view search"} {
			t.Run(operation+" "+prefix, func(t *testing.T) {
				ctx, root := t.Context(), t.TempDir()
				for _, session := range []string{"first", "second"} {
					commitHalfApplied(t, root, session)
				}
				check := func(engine memorystorage.Engine) {
					found := 0
					if operation == "list" || operation == "view list" {
						entries, _, err := engine.List(ctx, txnProject, prefix, 8, 100)
						require.NoError(t, err)
						for _, entry := range entries {
							if entry.Type == memorystorage.FileTypeFile {
								found++
							}
						}
					} else {
						chunks, err := engine.Search(ctx, txnProject, "needle", prefix, 10)
						require.NoError(t, err)
						found = len(chunks)
					}
					require.Equal(t, 4, found)
				}
				engine := openTest(t, root)
				if operation == "list" || operation == "search" {
					check(engine)
					return
				}
				require.NoError(t, engine.Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
					check(view)
					return nil
				}))
			})
		}
	}
}

// TestViewFinishesOtherSessionsCommit lets a transaction read another session
// completely, and its own session under an equivalent name without deadlock.
func TestViewFinishesOtherSessionsCommit(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	commitHalfApplied(t, root, "other")
	require.NoError(t, openTest(t, root).Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
		for _, name := range []string{"first", "second"} {
			body, err := view.Read(ctx, txnProject, "/memory/other/"+name, 0, -1)
			require.NoError(t, err)
			require.Equal(t, "needle", body)
			info, err := view.Stat(ctx, txnProject, "/memory/other/"+name)
			require.NoError(t, err)
			require.True(t, info.Exists)
		}
		_, err := view.Read(ctx, txnProject, "/memory/S/log", 0, -1)
		return err
	}))
	requireNoControlFiles(t, root)
}

// TestFailedJournalRemovalIsRetried cannot confirm that a journal's removal is
// durable. The journal must be visible again before the session is unlocked, so
// a later ordinary write first has to retire it durably.
func TestFailedJournalRemovalIsRetried(t *testing.T) {
	root := t.TempDir()
	journal := filepath.Join(root, controlRoot, txnProject, sessionKey(txnSession)+journalSuffix)
	retiring := false
	ctx := fault.With(t.Context(), func(step, _ string) error {
		retiring = retiring || step == "retire"
		if retiring && step == "sync-dir" {
			return errInjected
		}
		return nil
	})
	err := openTest(t, root).Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
		return view.Write(ctx, txnProject, txnRoot+"state", "old", memorystorage.WriteModeTruncate, 0)
	})
	require.ErrorIs(t, err, errInjected)
	outcome, published := memorystorage.PublishedCommit(err)
	require.True(t, published)
	require.Equal(t, memorystorage.CommitOutcomeDurable, outcome)
	require.FileExists(t, journal)

	var retired []string
	ctx = fault.With(t.Context(), func(step, target string) error {
		if step == "retire" || len(retired) > 0 {
			retired = append(retired, step+" "+target)
		}
		return nil
	})
	engine := openTest(t, root)
	require.NoError(t, engine.Write(ctx, txnProject, txnRoot+"state", "newer", memorystorage.WriteModeTruncate, 0))
	require.Len(t, retired, 2, "the removal must be flushed before the write")
	require.Contains(t, retired[1], "sync-dir ")
	require.NoFileExists(t, journal)
	body, err := engine.Read(t.Context(), txnProject, txnRoot+"state", 0, -1)
	require.NoError(t, err)
	require.Equal(t, "newer", body)
}

// TestAliasedTargetsAreRejected prevents a lost append when two names share one
// file. Changing only one of the names still works.
func TestAliasedTargetsAreRejected(t *testing.T) {
	for _, kind := range []string{"hard link", "symbolic link"} {
		t.Run(kind, func(t *testing.T) {
			ctx, root := t.Context(), seedRoot(t)
			session := filepath.Join(root, txnProject, "memory", "s")
			if kind == "hard link" {
				require.NoError(t, os.Link(filepath.Join(session, "log"), filepath.Join(session, "alias")))
			} else if err := os.Symlink("log", filepath.Join(session, "alias")); err != nil {
				t.Skipf("symbolic links are unavailable: %v", err)
			}
			engine := openTest(t, root)
			appendTo := func(names ...string) error {
				return engine.Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
					for _, name := range names {
						if err := view.Write(ctx, txnProject, txnRoot+name, name+"\n", memorystorage.WriteModeAppend, 0); err != nil {
							return err
						}
					}
					return nil
				})
			}
			require.ErrorContains(t, appendTo("log", "alias"), "one file through two names")
			body, err := engine.Read(ctx, txnProject, txnRoot+"log", 0, -1)
			require.NoError(t, err)
			require.Equal(t, "zero\n", body)
			require.NoError(t, appendTo("alias"))
			body, err = engine.Read(ctx, txnProject, txnRoot+"log", 0, -1)
			require.NoError(t, err)
			require.Equal(t, "zero\nalias\n", body)
		})
	}
}

// TestViewShowsImpliedDirectory keeps Stat consistent with List.
func TestViewShowsImpliedDirectory(t *testing.T) {
	ctx := t.Context()
	require.NoError(t, openTest(t, t.TempDir()).Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
		require.NoError(t, view.Write(ctx, txnProject, txnRoot+"dir/sub/a", "", memorystorage.WriteModeAppend, 0))
		for _, name := range []string{"dir", "dir/sub"} {
			info, err := view.Stat(ctx, txnProject, txnRoot+name)
			require.NoError(t, err)
			require.True(t, info.Exists)
			require.Equal(t, memorystorage.FileTypeDirectory, info.Type)
		}
		require.NoError(t, view.Delete(ctx, txnProject, txnRoot+"dir/sub/a", false))
		info, err := view.Stat(ctx, txnProject, txnRoot+"dir")
		require.NoError(t, err)
		require.False(t, info.Exists)
		return nil
	}))
}

// TestEmptyAppendCreatesFile keeps the ordinary effect of appending nothing.
func TestEmptyAppendCreatesFile(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	require.NoError(t, openTest(t, root).Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
		return view.Write(ctx, txnProject, txnRoot+"empty", "", memorystorage.WriteModeAppend, 0)
	}))
	require.FileExists(t, filepath.Join(root, txnProject, "memory", "s", "empty"))
}

// TestLeftoverProbeIsRemoved cleans up after a crash during preparation.
func TestLeftoverProbeIsRemoved(t *testing.T) {
	root := seedRoot(t)
	probe := filepath.Join(root, txnProject, "memory", "s", ".memory-txn-probe")
	require.NoError(t, os.WriteFile(probe, nil, 0o600))
	require.NoError(t, changeAll(t.Context(), openTest(t, root), "one"))
	require.Equal(t, stateAfter(), tree(t, filepath.Join(root, txnProject)))
}

// TestSessionKeyCoversAliases maps names that can share a directory to one lock.
func TestSessionKeyCoversAliases(t *testing.T) {
	for _, alias := range []string{"Session", "SESSION", "session.", "session. ", "session "} {
		require.Equal(t, sessionKey("session"), sessionKey(alias), "%q", alias)
	}
	require.NotEqual(t, sessionKey("session"), sessionKey("session-2"))
}
