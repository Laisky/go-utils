package local

import (
	"context"
	stdErrors "errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v7/agents/memory/internal/fault"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
	memorystorage "github.com/Laisky/go-utils/v7/agents/memory/storage"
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

// TestFailedJournalRetirementBlocksSession cannot make the mark on an applied
// journal durable. Until that succeeds, no operation may use the session, in any
// process. Afterwards, a journal that reappears cannot undo a later change.
func TestFailedJournalRetirementBlocksSession(t *testing.T) {
	root := t.TempDir()
	journal := filepath.Join(root, controlRoot, txnProject, sessionKey(txnSession)+journalSuffix)
	failing := func() context.Context {
		return fault.With(t.Context(), func(step, target string) error {
			if step == "sync" && strings.HasSuffix(target, journalSuffix) {
				return errInjected
			}
			return nil
		})
	}
	write := func(ctx context.Context, body string) error {
		return openTest(t, root).Write(ctx, txnProject, txnRoot+"state", body, memorystorage.WriteModeTruncate, 0)
	}
	err := openTest(t, root).Transaction(failing(), txnProject, txnSession, func(view memorystorage.Engine) error {
		return view.Write(t.Context(), txnProject, txnRoot+"state", "old", memorystorage.WriteModeTruncate, 0)
	})
	require.ErrorIs(t, err, errInjected)
	outcome, published := memorystorage.PublishedCommit(err)
	require.True(t, published)
	require.Equal(t, memorystorage.CommitOutcomeDurable, outcome)
	for range 2 { // Each attempt is a new handle, as in a new process.
		require.ErrorIs(t, write(failing(), "blocked"), errInjected)
		require.ErrorIs(t, openTest(t, root).Delete(failing(), txnProject, txnRoot+"state", false), errInjected)
		require.ErrorIs(t, openTest(t, root).Transaction(failing(), txnProject, txnSession,
			func(memorystorage.Engine) error { return nil }), errInjected)
		body, readErr := openTest(t, root).Read(failing(), txnProject, txnRoot+"state", 0, -1)
		require.NoError(t, readErr, "ordinary reads keep working")
		require.Equal(t, "old", body)
	}
	marked, err := os.ReadFile(journal)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(marked), retiredMarker))

	var steps []string
	ctx := fault.With(t.Context(), func(step, _ string) error { steps = append(steps, step); return nil })
	require.NoError(t, write(ctx, "newer"))
	require.Equal(t, []string{"retire", "sync", "remove"}, steps, "a retired journal is marked again, but never replayed")
	require.NoFileExists(t, journal)

	// The removal may be lost in a power failure, but the durable mark is not.
	require.NoError(t, os.WriteFile(journal, marked, 0o600))
	body, err := openTest(t, root).Read(t.Context(), txnProject, txnRoot+"state", 0, -1)
	require.NoError(t, err)
	require.Equal(t, "newer", body)
	require.NoFileExists(t, journal)
}

// TestOptionalChangesNeverFail commits required changes without telemetry if the
// journal cannot be written, and ignores a failure of telemetry alone.
func TestOptionalChangesNeverFail(t *testing.T) {
	for _, required := range []bool{true, false} {
		root, failed := seedRoot(t), false
		ctx := fault.With(t.Context(), func(step, _ string) error {
			if step == "publish" && !failed {
				failed = true
				return errInjected
			}
			return nil
		})
		require.NoError(t, openTest(t, root).Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
			optional, ok := view.(*txn.View)
			require.True(t, ok)
			if err := optional.WriteOptional(ctx, txnProject, txnRoot+"metrics", "m"); err != nil || !required {
				return err
			}
			return view.Write(ctx, txnProject, txnRoot+"latest", "kept", memorystorage.WriteModeTruncate, 0)
		}))
		require.True(t, failed)
		state := tree(t, filepath.Join(root, txnProject))
		require.NotContains(t, state, "memory/s/metrics")
		require.Equal(t, map[bool]string{true: "kept", false: "zero"}[required], state["memory/s/latest"])
		requireNoControlFiles(t, root)
	}
}

// TestOptionalContentHasItsOwnLimit keeps the space for required content.
func TestOptionalContentHasItsOwnLimit(t *testing.T) {
	ctx := t.Context()
	require.NoError(t, openTest(t, t.TempDir()).Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
		optional, ok := view.(*txn.View)
		require.True(t, ok)
		large := strings.Repeat("x", 1<<20)
		require.NoError(t, optional.WriteOptional(ctx, txnProject, txnRoot+"metrics", large))
		require.Error(t, optional.WriteOptional(ctx, txnProject, txnRoot+"more", "x"))
		require.NoError(t, optional.WriteOptional(ctx, txnProject, txnRoot+"metrics", large), "replacing it needs no more space")
		return view.Write(ctx, txnProject, txnRoot+"metrics", "required", memorystorage.WriteModeTruncate, 0)
	}))
}

// TestViewListFillsLimitAfterDeletion returns entries behind deleted ones.
func TestViewListFillsLimitAfterDeletion(t *testing.T) {
	ctx, engine := t.Context(), openTest(t, t.TempDir())
	for _, name := range []string{"a", "b", "c"} {
		require.NoError(t, engine.Write(ctx, txnProject, txnRoot+name, "x", memorystorage.WriteModeTruncate, 0))
	}
	require.NoError(t, engine.Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
		require.NoError(t, view.Delete(ctx, txnProject, txnRoot+"a", false))
		entries, more, err := view.List(ctx, txnProject, "/memory/s", 1, 1)
		require.NoError(t, err)
		require.True(t, more)
		require.Len(t, entries, 1)
		require.Equal(t, txnRoot+"b", entries[0].Path)
		return nil
	}))
}

// TestMissingLocks keeps the previous behavior where files cannot be locked, even
// while a commit is pending. Recovery never undoes the changes made meanwhile.
func TestMissingLocks(t *testing.T) {
	ctx, root := t.Context(), seedRoot(t)
	interruptAt(t, root, "apply", 1)
	engine := openTest(t, root)
	engine.tryLock = func(*os.File, bool) (bool, error) { return false, stdErrors.ErrUnsupported }
	called := false
	err := engine.Transaction(ctx, txnProject, txnSession, func(memorystorage.Engine) error {
		called = true
		return nil
	})
	require.ErrorIs(t, err, memorystorage.ErrTransactionsUnsupported)
	require.ErrorIs(t, err, stdErrors.ErrUnsupported)
	require.False(t, called)
	require.NoError(t, engine.Write(ctx, txnProject, txnRoot+"latest", "newer", memorystorage.WriteModeTruncate, 0))
	body, err := engine.Read(ctx, txnProject, txnRoot+"log", 0, -1)
	require.NoError(t, err)
	require.Equal(t, "zero\n", body)

	require.NoError(t, recoverSession(ctx, t, root))
	want := stateBefore()
	want["memory/s/latest"], want["memory/s/deep/one"] = "newer", "/"
	require.Equal(t, want, tree(t, filepath.Join(root, txnProject)))
	requireNoControlFiles(t, root)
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

// TestLegacyProbeNameIsNotOwned keeps even empty files that an earlier version
// might have left behind, because their names do not establish ownership.
func TestLegacyProbeNameIsNotOwned(t *testing.T) {
	root := seedRoot(t)
	probe := filepath.Join(root, txnProject, "memory", "s", ".memory-txn-probe")
	require.NoError(t, os.WriteFile(probe, nil, 0o600))
	require.NoError(t, changeAll(t.Context(), openTest(t, root), "one"))
	expected := stateAfter()
	expected["memory/s/.memory-txn-probe"] = ""
	require.Equal(t, expected, tree(t, filepath.Join(root, txnProject)))
}

// TestSessionKeyCoversAliases maps names that can share a directory to one lock.
func TestSessionKeyCoversAliases(t *testing.T) {
	for _, alias := range []string{"Session", "SESSION", "session.", "session. ", "session "} {
		require.Equal(t, sessionKey("session"), sessionKey(alias), "%q", alias)
	}
	require.NotEqual(t, sessionKey("session"), sessionKey("session-2"))
}

// TestPreparationPreservesExistingProbeName protects user files using a name
// previously used by the preparation probe, including on pre-commit failure.
func TestPreparationPreservesExistingProbeName(t *testing.T) {
	for _, name := range []string{"abort", "commit"} {
		t.Run(name, func(t *testing.T) {
			ctx, root := t.Context(), seedRoot(t)
			engine := openTest(t, root)
			const prior = txnRoot + ".memory-txn-probe"
			const target = txnRoot + "new"
			require.NoError(t, engine.Write(ctx, txnProject, prior, "existing user data", memorystorage.WriteModeTruncate, 0))
			before := tree(t, filepath.Join(root, txnProject))
			txnCtx := ctx
			if name == "abort" {
				txnCtx = fault.With(ctx, func(step, _ string) error {
					if step == "publish" {
						return errInjected
					}
					return nil
				})
			}
			err := engine.Transaction(txnCtx, txnProject, txnSession, func(view memorystorage.Engine) error {
				return view.Write(txnCtx, txnProject, target, "new data", memorystorage.WriteModeTruncate, 0)
			})
			if name == "abort" {
				require.ErrorIs(t, err, errInjected)
				_, published := memorystorage.PublishedCommit(err)
				require.False(t, published)
			} else {
				require.NoError(t, err)
				before["memory/s/new"] = "new data"
			}
			require.Equal(t, before, tree(t, filepath.Join(root, txnProject)))
			requireNoControlFiles(t, root)
		})
	}
}
