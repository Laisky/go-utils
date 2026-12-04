package local

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v6/agents/memory/internal/fault"
	"github.com/Laisky/go-utils/v6/agents/memory/internal/txn"
	memorystorage "github.com/Laisky/go-utils/v6/agents/memory/storage"
)

// During an upgrade, an older version can still use the same root. It writes
// directly, with O_APPEND, and knows nothing about locks and journals.

// interruptAt leaves a committed changeAll transaction that failed at the given
// occurrence of a step.
func interruptAt(t *testing.T, root, step string, occurrence int) {
	t.Helper()
	ctx := fault.With(t.Context(), func(current, _ string) error {
		if current == step {
			if occurrence--; occurrence == 0 {
				return errInjected
			}
		}
		return nil
	})
	err := changeAll(ctx, openTest(t, root), "one")
	require.ErrorIs(t, err, errInjected)
	_, published := memorystorage.PublishedCommit(err)
	require.True(t, published)
}

// recoverSession finishes a pending transaction like a new process does.
func recoverSession(ctx context.Context, t *testing.T, root string) error {
	t.Helper()
	return openTest(t, root).Transaction(ctx, txnProject, txnSession, func(memorystorage.Engine) error { return nil })
}

// TestNewerDataIsNotOverwritten interrupts a commit at every change. Before
// recovery, an older version changes or deletes one file, or deletes more.
// Recovery must leave all files as that version left them.
func TestNewerDataIsNotOverwritten(t *testing.T) {
	session := filepath.Join(txnProject, "memory", "s")
	appendTo := func(name, content string) func(root string) error {
		return func(root string) error {
			file, err := os.OpenFile(filepath.Join(root, session, name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				return err
			}
			if _, err = file.WriteString(content); err != nil {
				return err
			}
			return file.Close()
		}
	}
	replace := func(name, content string) func(root string) error {
		return func(root string) error {
			return os.WriteFile(filepath.Join(root, session, name), []byte(content), 0o600)
		}
	}
	remove := func(name string) func(root string) error {
		return func(root string) error { return os.RemoveAll(filepath.Join(root, name)) }
	}
	for name, change := range map[string]func(root string) error{
		"replaced":         replace("latest", "newer"),
		"same size":        replace("latest", "ZERO"),
		"deletion changed": replace("old", "recreated"),
		"file deleted":     remove(filepath.Join(session, "latest")),
		"session deleted":  remove(session),
		"memory deleted":   remove(filepath.Join(txnProject, "memory")),
		"project deleted":  remove(txnProject),
	} {
		for _, step := range []string{"apply", "applied"} {
			for occurrence := 1; occurrence <= 4; occurrence++ {
				t.Run(fmt.Sprintf("%s/%s %d", name, step, occurrence), func(t *testing.T) {
					root := seedRoot(t)
					interruptAt(t, root, step, occurrence)
					require.NoError(t, change(root))
					before := tree(t, root)
					require.NoError(t, recoverSession(t.Context(), t, root))
					after := tree(t, root)
					for file, content := range before {
						if strings.HasPrefix(file, txnProject) {
							require.Equal(t, content, after[file], file)
						}
					}
					for file := range after {
						require.Contains(t, before, file, "recovery must not restore files")
					}
					requireNoControlFiles(t, root)
					require.NoError(t, changeAll(t.Context(), openTest(t, root), "two"))
				})
			}
		}
	}
	// Data that was appended before ours is newer. Data behind ours changes nothing.
	for content, want := range map[string]string{"no\n": "zero\nno\n", "longer than ours\n": "zero\nlonger than ours\n"} {
		root := seedRoot(t)
		interruptAt(t, root, "apply", 1)
		require.NoError(t, appendTo("log", content)(root))
		require.NoError(t, recoverSession(t.Context(), t, root))
		state := tree(t, filepath.Join(root, txnProject))
		require.Equal(t, want, state["memory/s/log"])
		require.Equal(t, "zero", state["memory/s/latest"], "the rest must not be applied either")
	}
	root := seedRoot(t)
	interruptAt(t, root, "applied", 1)
	require.NoError(t, appendTo("log", "newer\n")(root))
	require.NoError(t, recoverSession(t.Context(), t, root))
	want := stateAfter()
	want["memory/s/log"] += "newer\n"
	require.Equal(t, want, tree(t, filepath.Join(root, txnProject)))
}

// TestConcurrentOldAppendsAreKept lets an older version append to a file while
// transactions append to it as well. Neither may lose a line.
func TestConcurrentOldAppendsAreKept(t *testing.T) {
	const lines = 150
	ctx, root := t.Context(), seedRoot(t)
	engine, log := openTest(t, root), filepath.Join(root, txnProject, "memory", "s", "log")
	var group sync.WaitGroup
	var oldErr, newErr error
	group.Go(func() {
		for index := 0; index < 20*lines && oldErr == nil; index++ {
			var file *os.File
			if file, oldErr = os.OpenFile(log, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); oldErr == nil {
				_, oldErr = fmt.Fprintf(file, "old %d\n", index)
				_ = file.Close()
			}
		}
	})
	group.Go(func() {
		for index := 0; index < lines && newErr == nil; index++ {
			newErr = engine.Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
				return view.Write(ctx, txnProject, txnRoot+"log", fmt.Sprintf("new %d\n", index), memorystorage.WriteModeAppend, 0)
			})
		}
	})
	group.Wait()
	require.NoError(t, oldErr)
	require.NoError(t, newErr)
	body, err := os.ReadFile(log)
	require.NoError(t, err)
	seen := map[string]int{}
	for _, line := range strings.Split(string(body), "\n") {
		seen[line]++
	}
	for index := range 20 * lines {
		require.Equal(t, 1, seen[fmt.Sprintf("old %d", index)], "old %d", index)
	}
	for index := range lines {
		require.Equal(t, 1, seen[fmt.Sprintf("new %d", index)], "new %d", index)
	}
}

// TestEqualAppendsAreAllKept does not mistake the end of the original content for
// an append that was already applied.
func TestEqualAppendsAreAllKept(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	for range 3 {
		require.NoError(t, openTest(t, root).Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
			return view.Write(ctx, txnProject, txnRoot+"log", "{}\n", memorystorage.WriteModeAppend, 0)
		}))
	}
	body, err := openTest(t, root).Read(ctx, txnProject, txnRoot+"log", 0, -1)
	require.NoError(t, err)
	require.Equal(t, "{}\n{}\n{}\n", body)
}

// TestInterruptedJSONIsRewritten treats an invalid document as an interrupted
// write, and a valid different one as newer data. An appended line that is valid
// JSON must not make another program's incomplete line look like ours.
func TestInterruptedJSONIsRewritten(t *testing.T) {
	for content, want := range map[string]string{
		`{"v":1}`: `{"v":2,"new":true}`, `{"v":2,"n`: `{"v":2,"new":true}`, `{"v":1}ue}`: `{"v":2,"new":true}`,
		"": `{"v":2,"new":true}`, `{"v":3}`: `{"v":3}`,
	} {
		ctx, root := t.Context(), t.TempDir()
		require.NoError(t, openTest(t, root).Write(ctx, txnProject, txnRoot+"state.json", `{"v":1}`, memorystorage.WriteModeTruncate, 0))
		failing := fault.With(ctx, func(step, _ string) error {
			if step == "apply" {
				return errInjected
			}
			return nil
		})
		require.Error(t, openTest(t, root).Transaction(failing, txnProject, txnSession, func(view memorystorage.Engine) error {
			if err := view.Write(ctx, txnProject, txnRoot+"state.json", `{"v":2,"new":true}`, memorystorage.WriteModeTruncate, 0); err != nil {
				return err
			}
			return view.Write(ctx, txnProject, txnRoot+"log", "{\"id\":1}\n", memorystorage.WriteModeAppend, 0)
		}))
		session := filepath.Join(root, txnProject, "memory", "s")
		require.NoError(t, os.WriteFile(filepath.Join(session, "state.json"), []byte(content), 0o600))
		require.NoError(t, recoverSession(ctx, t, root))
		body, err := os.ReadFile(filepath.Join(session, "state.json"))
		require.NoError(t, err)
		require.Equal(t, want, string(body), "%q", content)
	}

	root := t.TempDir()
	engine := openTest(t, root)
	project, err := engine.openProjectRoot(txnProject, true)
	require.NoError(t, err)
	defer func() { require.NoError(t, project.Close()) }()
	require.NoError(t, project.WriteFile("log", []byte(`{"other":`), 0o600))
	require.NoError(t, engine.applyChange(t.Context(), project, txn.Change{Path: "/log", Kind: txn.KindAppend, Data: "{\"id\":1}\n"}))
	body, err := project.ReadFile("log")
	require.NoError(t, err)
	require.Equal(t, "{\"other\":{\"id\":1}\n", string(body))
}

// TestLinkedFilesAreNotOutdated deletes one name of a file and changes another, so
// that the deleted name shows the change first. No other program is involved, and
// recovery must finish the commit.
func TestLinkedFilesAreNotOutdated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges")
	}
	for name, link := range map[string]func(target, link string) error{
		"hard": os.Link, "symbolic": func(target, link string) error { return os.Symlink(filepath.Base(target), link) },
	} {
		for _, mode := range []memorystorage.WriteMode{memorystorage.WriteModeTruncate, memorystorage.WriteModeAppend} {
			ctx, root := t.Context(), t.TempDir()
			require.NoError(t, openTest(t, root).Write(ctx, txnProject, txnRoot+"a", "old", memorystorage.WriteModeTruncate, 0))
			session := filepath.Join(root, txnProject, "memory", "s")
			require.NoError(t, link(filepath.Join(session, "a"), filepath.Join(session, "b")))
			failing := fault.With(ctx, func(step, target string) error {
				if step == "apply" && target == txnRoot+"b" {
					return errInjected
				}
				return nil
			})
			require.ErrorIs(t, openTest(t, root).Transaction(failing, txnProject, txnSession, func(view memorystorage.Engine) error {
				if err := view.Write(ctx, txnProject, txnRoot+"a", "new", mode, 0); err != nil {
					return err
				}
				if err := view.Delete(ctx, txnProject, txnRoot+"b", false); err != nil {
					return err
				}
				return view.Write(ctx, txnProject, txnRoot+"c", "last", memorystorage.WriteModeTruncate, 0)
			}), errInjected)
			require.NoError(t, recoverSession(ctx, t, root))
			require.NoFileExists(t, filepath.Join(session, "b"), name)
			require.Equal(t, "last", tree(t, session)["c"], name)
		}
	}
}

// TestReplacedDirectoryDoesNotBlockSession discards a commit whose directory was
// replaced by a file, or whose file was replaced by a directory.
func TestReplacedDirectoryDoesNotBlockSession(t *testing.T) {
	for _, replaced := range []string{"", "latest"} {
		root := seedRoot(t)
		interruptAt(t, root, "apply", 1)
		target := filepath.Join(root, txnProject, "memory", "s", replaced)
		require.NoError(t, os.RemoveAll(target))
		if replaced == "" {
			require.NoError(t, os.WriteFile(target, []byte("file"), 0o600))
		} else {
			require.NoError(t, os.Mkdir(target, 0o700))
		}
		require.NoError(t, recoverSession(t.Context(), t, root))
		requireNoControlFiles(t, root)
	}
}

// TestOnlyDocumentsCanBeDamaged keeps newer text in a file that is not a JSON
// document, although the interrupted commit's content happens to be valid JSON.
func TestOnlyDocumentsCanBeDamaged(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	for _, name := range []string{"notes.md", "lines.ndjson", "plain"} {
		require.NoError(t, openTest(t, root).Write(ctx, txnProject, txnRoot+name, "0", memorystorage.WriteModeTruncate, 0))
		failing := fault.With(ctx, func(step, _ string) error {
			if step == "apply" {
				return errInjected
			}
			return nil
		})
		require.ErrorIs(t, openTest(t, root).Transaction(failing, txnProject, txnSession, func(view memorystorage.Engine) error {
			return view.Write(ctx, txnProject, txnRoot+name, "1", memorystorage.WriteModeTruncate, 0)
		}), errInjected)
		file := filepath.Join(root, txnProject, "memory", "s", name)
		require.NoError(t, os.WriteFile(file, []byte("newer"), 0o600))
		require.NoError(t, recoverSession(ctx, t, root))
		body, err := os.ReadFile(file)
		require.NoError(t, err)
		require.Equal(t, "newer", string(body), name)
	}
}

// TestOversizedJournalIsSetAside does not let a journal that is too large to read
// block its session.
func TestOversizedJournalIsSetAside(t *testing.T) {
	root := seedRoot(t)
	directory := filepath.Join(root, controlRoot, txnProject)
	journal := filepath.Join(directory, sessionKey(txnSession)+journalSuffix)
	require.NoError(t, os.WriteFile(journal, nil, 0o600))
	require.NoError(t, os.Truncate(journal, maxJournalBytes+1)) // The file is sparse.
	require.NoError(t, changeAll(t.Context(), openTest(t, root), "one"))
	require.Equal(t, stateAfter(), tree(t, filepath.Join(root, txnProject)))
	kept, err := filepath.Glob(filepath.Join(directory, sessionKey(txnSession)+damagedSuffix+"*"))
	require.NoError(t, err)
	require.Len(t, kept, 1)
	info, err := os.Stat(kept[0])
	require.NoError(t, err)
	require.Equal(t, int64(maxJournalBytes+1), info.Size())
}

// TestProjectCaseDoesNotLoseCommit finishes a commit that was made with another
// spelling of the project. On a case-insensitive filesystem, both spellings share
// one directory and its journals. Here, the journal is moved there instead.
func TestProjectCaseDoesNotLoseCommit(t *testing.T) {
	root := seedRoot(t)
	interruptAt(t, root, "apply", 1)
	for _, directory := range []string{root, filepath.Join(root, controlRoot)} {
		require.NoError(t, os.Rename(filepath.Join(directory, txnProject), filepath.Join(directory, strings.ToUpper(txnProject))))
	}
	require.NoError(t, openTest(t, root).Transaction(t.Context(), strings.ToUpper(txnProject), txnSession,
		func(memorystorage.Engine) error { return nil }))
	require.Equal(t, stateAfter(), tree(t, filepath.Join(root, strings.ToUpper(txnProject))))
	requireNoControlFiles(t, root)
}

// TestUncheckedSessionAbortsCommit changes nothing if the session's directory
// cannot be checked. Treating it as missing would record a new session, and
// recovery could then restore one that an old instance has deleted.
func TestUncheckedSessionAbortsCommit(t *testing.T) {
	root := seedRoot(t)
	ctx := fault.With(t.Context(), func(step, _ string) error {
		if step == "inspect" {
			return errInjected
		}
		return nil
	})
	err := changeAll(ctx, openTest(t, root), "one")
	require.ErrorIs(t, err, errInjected)
	_, published := memorystorage.PublishedCommit(err)
	require.False(t, published)
	require.Equal(t, stateBefore(), tree(t, filepath.Join(root, txnProject)))
	requireNoControlFiles(t, root)
}
