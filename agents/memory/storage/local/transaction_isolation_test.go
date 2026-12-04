package local

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Laisky/errors/v2"
	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v7/agents/memory/internal/fault"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
	memorystorage "github.com/Laisky/go-utils/v7/agents/memory/storage"
)

// TestTransactionLocking bounds waiting, blocks only the same session and its
// ordinary writes, and never blocks reads or unrelated paths.
func TestTransactionLocking(t *testing.T) {
	root := t.TempDir()
	owner, other := openTest(t, root), openTest(t, root)
	ctx := t.Context()
	noChange := func(memorystorage.Engine) error { return nil }
	require.NoError(t, owner.Transaction(ctx, txnProject, txnSession, func(memorystorage.Engine) error {
		short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
		defer cancel()
		require.ErrorIs(t, other.Transaction(short, txnProject, txnSession, noChange), context.DeadlineExceeded)
		require.ErrorIs(t, other.Transaction(short, txnProject, strings.ToUpper(txnSession), noChange),
			context.DeadlineExceeded, "names may share a directory on a case-insensitive filesystem")

		other.lockWait = 30 * time.Millisecond
		require.ErrorIs(t, other.Transaction(context.Background(), txnProject, txnSession, noChange), context.DeadlineExceeded)
		require.ErrorIs(t, other.Write(ctx, txnProject, txnRoot+"a", "x", memorystorage.WriteModeTruncate, 0), context.DeadlineExceeded)
		require.ErrorIs(t, other.Delete(ctx, txnProject, "/memory", true), context.DeadlineExceeded)

		require.NoError(t, changeOther(ctx, other, "another"))
		require.NoError(t, other.Write(ctx, txnProject, "/notes/a", "x", memorystorage.WriteModeTruncate, 0))
		require.NoError(t, other.Write(ctx, "second", txnRoot+"a", "x", memorystorage.WriteModeTruncate, 0))
		_, err := other.Read(ctx, txnProject, txnRoot+"a", 0, -1)
		require.NoError(t, err)
		return nil
	}))
	require.NoError(t, other.Transaction(ctx, txnProject, txnSession, noChange))
	require.NoError(t, other.Delete(ctx, txnProject, "/memory", true))
}

// changeOther commits one change in another session.
func changeOther(ctx context.Context, engine *Engine, session string) error {
	return engine.Transaction(ctx, txnProject, session, func(view memorystorage.Engine) error {
		return view.Write(ctx, txnProject, "/memory/"+session+"/a", "x", memorystorage.WriteModeTruncate, 0)
	})
}

// TestTransactionAcrossProcesses increments one counter from several processes.
func TestTransactionAcrossProcesses(t *testing.T) {
	const variable, increments, processes = "GO_UTILS_TXN_COUNTER_ROOT", 15, 4
	if root := os.Getenv(variable); root != "" {
		engine := openTest(t, root)
		for range increments {
			require.NoError(t, engine.Transaction(t.Context(), txnProject, txnSession, func(view memorystorage.Engine) error {
				body, err := view.Read(t.Context(), txnProject, txnRoot+"counter", 0, -1)
				if err != nil {
					return err
				}
				return view.Write(t.Context(), txnProject, txnRoot+"counter", body+"x", memorystorage.WriteModeTruncate, 0)
			}))
		}
		return
	}
	root := t.TempDir()
	results := make(chan error, processes)
	for range processes {
		command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTransactionAcrossProcesses$")
		command.Env = append(os.Environ(), variable+"="+root)
		go func() {
			output, err := command.CombinedOutput()
			results <- errors.Wrap(err, string(output))
		}()
	}
	for range processes {
		require.NoError(t, <-results)
	}
	require.Len(t, tree(t, filepath.Join(root, txnProject))["memory/s/counter"], processes*increments)
}

// TestTransactionScope confines changes to the session and the callback.
func TestTransactionScope(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	engine := openTest(t, root)
	var escaped memorystorage.Engine
	require.NoError(t, engine.Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
		escaped = view
		for _, target := range []string{"/notes", "/memory/other/a", "/memory/s", "/memory/s/../other/a", "/memory/s/"} {
			require.Errorf(t, view.Write(ctx, txnProject, target, "x", memorystorage.WriteModeTruncate, 0), "%s", target)
			require.Errorf(t, view.Delete(ctx, txnProject, target, true), "%s", target)
		}
		require.Error(t, view.Write(ctx, "other", txnRoot+"a", "x", memorystorage.WriteModeTruncate, 0))
		_, err := view.Read(ctx, "other", txnRoot+"a", 0, -1)
		require.Error(t, err)
		return nil
	}))
	require.Error(t, escaped.Write(ctx, txnProject, txnRoot+"a", "x", memorystorage.WriteModeTruncate, 0))
	require.NoDirExists(t, filepath.Join(root, txnProject))
	for _, session := range []string{"", "..", "a/b"} {
		require.Error(t, engine.Transaction(ctx, txnProject, session, func(memorystorage.Engine) error { return nil }))
	}
	require.Error(t, engine.Transaction(ctx, "../x", txnSession, func(memorystorage.Engine) error { return nil }))
}

// TestAbortedTransactionLeavesNoTrace covers callback errors, panics,
// cancellation and conflicts that could not be applied after the commit point.
func TestAbortedTransactionLeavesNoTrace(t *testing.T) {
	write := func(ctx context.Context, view memorystorage.Engine, name string) error {
		return view.Write(ctx, txnProject, txnRoot+name, "x", memorystorage.WriteModeTruncate, 0)
	}
	for name, run := range map[string]func(ctx context.Context, cancel func(), view memorystorage.Engine) error{
		"error": func(ctx context.Context, _ func(), view memorystorage.Engine) error {
			return errors.Join(write(ctx, view, "new/a"), errInjected)
		},
		"cancel": func(ctx context.Context, cancel func(), view memorystorage.Engine) error {
			defer cancel()
			return write(ctx, view, "new/a")
		},
		"panic": func(ctx context.Context, _ func(), view memorystorage.Engine) error {
			require.NoError(t, write(ctx, view, "new/a"))
			panic(errInjected)
		},
		"parent is a file":      func(ctx context.Context, _ func(), view memorystorage.Engine) error { return write(ctx, view, "log/a") },
		"target is a directory": func(ctx context.Context, _ func(), view memorystorage.Engine) error { return write(ctx, view, "deep") },
		"staged parent is a file": func(ctx context.Context, _ func(), view memorystorage.Engine) error {
			return errors.Join(write(ctx, view, "new"), write(ctx, view, "new/a"))
		},
		"staged child exists": func(ctx context.Context, _ func(), view memorystorage.Engine) error {
			return errors.Join(write(ctx, view, "new/a"), write(ctx, view, "new"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := seedRoot(t)
			engine := openTest(t, root)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			attempt := func() error {
				return engine.Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
					return run(ctx, cancel, view)
				})
			}
			if name == "panic" {
				require.Panics(t, func() { _ = attempt() })
			} else {
				require.Error(t, attempt())
			}
			require.Equal(t, stateBefore(), tree(t, filepath.Join(root, txnProject)))
			requireNoControlFiles(t, root)
			require.NoError(t, changeAll(t.Context(), engine, "one"), "the session must be unlocked")
		})
	}
}

// TestDamagedJournalIsSetAside keeps a journal that can never be applied, without
// interpreting it, and continues its session with the files as they are.
func TestDamagedJournalIsSetAside(t *testing.T) {
	foreign, err := txn.Record{ID: "id", Project: txnProject, Session: "other", Changes: []txn.Change{
		{Path: "/memory/other/a", Kind: txn.KindWrite, Data: "x"},
	}}.Encode()
	require.NoError(t, err)
	for name, body := range map[string][]byte{
		"garbage": []byte("garbage"), "empty": {}, "truncated": foreign[:len(foreign)-1], "other session": foreign,
	} {
		for _, operation := range []string{"read", "transaction", "write", "delete all"} {
			t.Run(name+"/"+operation, func(t *testing.T) {
				root := seedRoot(t)
				directory := filepath.Join(root, controlRoot, txnProject)
				journal := filepath.Join(directory, sessionKey(txnSession)+journalSuffix)
				require.NoError(t, os.WriteFile(journal, body, 0o600))
				engine, want := openTest(t, root), stateBefore()
				switch operation {
				case "read":
					content, err := engine.Read(t.Context(), txnProject, txnRoot+"log", 0, -1)
					require.NoError(t, err)
					require.Equal(t, "zero\n", content)
				case "transaction":
					require.NoError(t, changeAll(t.Context(), engine, "one"))
					want = stateAfter()
				case "write":
					require.NoError(t, engine.Write(t.Context(), txnProject, txnRoot+"log", "x", memorystorage.WriteModeTruncate, 0))
					want["memory/s/log"] = "x"
				case "delete all":
					require.NoError(t, engine.Delete(t.Context(), txnProject, "/memory", true))
					want = map[string]string{".": "/"}
				}
				require.Equal(t, want, tree(t, filepath.Join(root, txnProject)))
				require.NoFileExists(t, journal)
				kept, err := filepath.Glob(filepath.Join(directory, sessionKey(txnSession)+damagedSuffix+"*"))
				require.NoError(t, err)
				require.Len(t, kept, 1)
				content, err := os.ReadFile(kept[0])
				require.NoError(t, err)
				require.Equal(t, string(body), string(content), "the journal must be kept unchanged")
			})
		}
	}
}

// TestTransactionPreservesFiles keeps the inode, hard links and permissions of
// changed files, and never touches unrelated entries in the storage root.
func TestTransactionPreservesFiles(t *testing.T) {
	root := seedRoot(t)
	session := filepath.Join(root, txnProject, "memory", "s")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "generation-archive"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "current"), []byte("unrelated"), 0o600))
	before := map[string]fs.FileInfo{}
	for _, name := range []string{"log", "latest"} {
		require.NoError(t, os.Chmod(filepath.Join(session, name), 0o640))
		require.NoError(t, os.Link(filepath.Join(session, name), filepath.Join(root, name+"-link")))
		info, err := os.Stat(filepath.Join(session, name))
		require.NoError(t, err)
		before[name] = info
	}
	require.NoError(t, changeAll(t.Context(), openTest(t, root), "one"))
	for name, old := range before {
		info, err := os.Stat(filepath.Join(session, name))
		require.NoError(t, err)
		require.True(t, os.SameFile(old, info), "%s must keep its identity", name)
		require.Equal(t, old.Mode(), info.Mode())
		linked, err := os.ReadFile(filepath.Join(root, name+"-link"))
		require.NoError(t, err)
		require.Equal(t, stateAfter()["memory/s/"+name], string(linked))
	}
	require.DirExists(t, filepath.Join(root, "generation-archive"))
	body, err := os.ReadFile(filepath.Join(root, "current"))
	require.NoError(t, err)
	require.Equal(t, "unrelated", string(body))
}

// TestTransactionWithoutWriteAccess permits reads of a read-only root and rejects
// changes. While a pending transaction cannot be finished, only ordinary reads work.
func TestTransactionWithoutWriteAccess(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a real permission failure as a nonroot user")
	}
	for _, used := range []bool{false, true} {
		t.Run(fmt.Sprintf("previously_used_%t", used), func(t *testing.T) {
			root := t.TempDir()
			session := filepath.Join(root, txnProject, "memory", "s")
			require.NoError(t, os.MkdirAll(session, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(session, "log"), []byte("text"), 0o600))
			if used {
				require.NoError(t, openTest(t, root).Transaction(t.Context(), txnProject, txnSession,
					func(memorystorage.Engine) error { return nil }))
			}
			setModes(t, root, 0o500, 0o400)
			t.Cleanup(func() { setModes(t, root, 0o700, 0o600) })
			engine := openTest(t, root)
			require.NoError(t, engine.Transaction(t.Context(), txnProject, txnSession, func(view memorystorage.Engine) error {
				body, err := view.Read(t.Context(), txnProject, txnRoot+"log", 0, -1)
				require.NoError(t, err)
				require.Equal(t, "text", body)
				require.ErrorIs(t, view.Write(t.Context(), txnProject, txnRoot+"log", "x", memorystorage.WriteModeAppend, 0), fs.ErrPermission)
				return nil
			}))
			require.ErrorIs(t, engine.Write(t.Context(), txnProject, txnRoot+"log", "x", memorystorage.WriteModeAppend, 0), fs.ErrPermission)
		})
	}

	t.Run("pending", func(t *testing.T) {
		root := seedRoot(t)
		ctx := fault.With(t.Context(), func(step, _ string) error {
			if step == "apply" {
				return errInjected
			}
			return nil
		})
		require.Error(t, changeAll(ctx, openTest(t, root), "one"))
		setModes(t, root, 0o500, 0o400)
		t.Cleanup(func() { setModes(t, root, 0o700, 0o600) })
		content, err := openTest(t, root).Read(t.Context(), txnProject, txnRoot+"log", 0, -1)
		require.NoError(t, err, "ordinary reads return what is stored")
		require.Equal(t, "zero\n", content)
		err = recoverSession(t.Context(), t, root)
		require.ErrorIs(t, err, fs.ErrPermission)
		require.ErrorIs(t, err, txn.ErrCannotStart)
		setModes(t, root, 0o700, 0o600)
		body, err := openTest(t, root).Read(t.Context(), txnProject, txnRoot+"log", 0, -1)
		require.NoError(t, err)
		require.Equal(t, "zero\none\n", body)
	})
}

// setModes changes every directory and file below root, parents last when
// restricting access and first when restoring it.
func setModes(t *testing.T, root string, directory, file fs.FileMode) {
	t.Helper()
	require.NoError(t, os.Chmod(root, 0o700))
	var names []string
	require.NoError(t, filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err == nil && entry.IsDir() {
			err = os.Chmod(name, 0o700)
		}
		names = append(names, name)
		return err
	}))
	slices.Reverse(names)
	for _, name := range names {
		info, err := os.Lstat(name)
		require.NoError(t, err)
		mode := file
		if info.IsDir() {
			mode = directory
		}
		require.NoError(t, os.Chmod(name, mode))
	}
}

// TestUnwritableTargetAbortsBeforeCommit detects real permission problems while
// the transaction can still be abandoned, except for optional telemetry.
func TestUnwritableTargetAbortsBeforeCommit(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a real permission failure as a nonroot user")
	}
	for _, target := range []string{"log", "latest", "deep", "."} {
		t.Run(target, func(t *testing.T) {
			root := seedRoot(t)
			blocked := filepath.Join(root, txnProject, "memory", "s", target)
			info, err := os.Stat(blocked)
			require.NoError(t, err)
			require.NoError(t, os.Chmod(blocked, info.Mode().Perm()&0o500))
			t.Cleanup(func() { _ = os.Chmod(blocked, info.Mode().Perm()) })
			err = changeAll(t.Context(), openTest(t, root), "one")
			require.ErrorIs(t, err, fs.ErrPermission)
			_, published := memorystorage.PublishedCommit(err)
			require.False(t, published)
			require.Equal(t, stateBefore(), tree(t, filepath.Join(root, txnProject)))
			require.NoError(t, os.Chmod(blocked, info.Mode().Perm()))
			require.NoError(t, changeAll(t.Context(), openTest(t, root), "one"))
		})
	}

	root := seedRoot(t)
	telemetry := filepath.Join(root, txnProject, "memory", "s", "latest")
	require.NoError(t, os.Chmod(telemetry, 0o400))
	require.NoError(t, openTest(t, root).Transaction(t.Context(), txnProject, txnSession, func(view memorystorage.Engine) error {
		optional, ok := view.(*txn.View)
		require.True(t, ok)
		return errors.Join(
			optional.WriteOptional(t.Context(), txnProject, txnRoot+"latest", "ignored"),
			view.Write(t.Context(), txnProject, txnRoot+"log", "kept\n", memorystorage.WriteModeAppend, 0))
	}))
	state := tree(t, filepath.Join(root, txnProject))
	require.Equal(t, "zero", state["memory/s/latest"])
	require.Equal(t, "zero\nkept\n", state["memory/s/log"])
}
