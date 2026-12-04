package local

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Laisky/errors/v2"
	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v7/agents/memory/internal/fault"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
	memorystorage "github.com/Laisky/go-utils/v7/agents/memory/storage"
)

const (
	txnProject = "demo"
	txnSession = "s"
	txnRoot    = "/memory/s/"
)

var errInjected = errors.New("injected storage fault")

// openTest opens an independent handle on root.
func openTest(t *testing.T, root string) *Engine {
	t.Helper()
	engine, err := NewEngine(Config{RootDir: root})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	return engine
}

// changeAll makes every kind of change, including new nested directories.
func changeAll(ctx context.Context, engine *Engine, id string) error {
	return engine.Transaction(ctx, txnProject, txnSession, func(view memorystorage.Engine) error {
		for _, name := range []string{"log", "deep/" + id + "/log"} {
			if err := view.Write(ctx, txnProject, txnRoot+name, id+"\n", memorystorage.WriteModeAppend, 0); err != nil {
				return err
			}
		}
		if err := view.Write(ctx, txnProject, txnRoot+"latest", id, memorystorage.WriteModeTruncate, 0); err != nil {
			return err
		}
		return view.Delete(ctx, txnProject, txnRoot+"old", false)
	})
}

// seedRoot stores the state before a tested transaction.
func seedRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	engine := openTest(t, root)
	require.NoError(t, changeAll(t.Context(), engine, "zero"))
	require.NoError(t, engine.Write(t.Context(), txnProject, txnRoot+"old", "obsolete", memorystorage.WriteModeTruncate, 0))
	return root
}

// tree returns every path below dir; directories have the value "/".
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	found := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(dir, name)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if entry.IsDir() {
			found[relative] = "/"
			return nil
		}
		body, err := os.ReadFile(name)
		found[relative] = string(body)
		return err
	}))
	return found
}

// onlyFiles removes directories from a tree.
func onlyFiles(state map[string]string) map[string]string {
	maps.DeleteFunc(state, func(_, body string) bool { return body == "/" })
	return state
}

// stateBefore and stateAfter are the only states a reader may ever observe.
func stateBefore() map[string]string {
	return map[string]string{
		".": "/", "memory": "/", "memory/s": "/", "memory/s/deep": "/", "memory/s/deep/zero": "/",
		"memory/s/deep/zero/log": "zero\n", "memory/s/log": "zero\n", "memory/s/latest": "zero",
		"memory/s/old": "obsolete",
	}
}

// stateAfter returns the complete state after changeAll(one).
func stateAfter() map[string]string {
	state := stateBefore()
	delete(state, "memory/s/old")
	maps.Copy(state, map[string]string{
		"memory/s/deep/one": "/", "memory/s/deep/one/log": "one\n",
		"memory/s/log": "zero\none\n", "memory/s/latest": "one",
	})
	return state
}

// requireNoControlFiles requires that only lock files remain.
func requireNoControlFiles(t *testing.T, root string) {
	t.Helper()
	for name, body := range tree(t, filepath.Join(root, controlRoot)) {
		require.Truef(t, body == "/" || strings.HasSuffix(name, ".lock"), "unexpected control file %s", name)
	}
}

// protocolSteps lists the fault points that one changeAll transaction passes.
func protocolSteps(t *testing.T) []string {
	t.Helper()
	var steps []string
	ctx := fault.With(t.Context(), func(step, target string) error {
		steps = append(steps, step+" "+filepath.Base(target))
		return nil
	})
	require.NoError(t, changeAll(ctx, openTest(t, seedRoot(t)), "one"))
	require.Contains(t, steps, "published "+sessionKey(txnSession)+journalSuffix)
	require.Contains(t, steps, "applied old")
	return steps
}

// TestTransactionFaultAtEveryStep fails each step of a commit once. A failure
// before publication leaves no trace. After it, the error says so, and an
// independent handle finishes the transaction before any ordinary operation.
func TestTransactionFaultAtEveryStep(t *testing.T) {
	steps := protocolSteps(t)
	commitPoint := slices.IndexFunc(steps, func(step string) bool { return strings.HasPrefix(step, "published ") })
	for at, name := range steps {
		t.Run(fmt.Sprintf("%02d %s", at, name), func(t *testing.T) {
			root := seedRoot(t)
			count := -1
			ctx := fault.With(t.Context(), func(string, string) error {
				if count++; count == at {
					return errInjected
				}
				return nil
			})
			err := changeAll(ctx, openTest(t, root), "one")
			require.ErrorIs(t, err, errInjected)
			outcome, published := memorystorage.PublishedCommit(err)
			require.Equal(t, at >= commitPoint, published)
			project := filepath.Join(root, txnProject)
			if !published {
				require.Equal(t, stateBefore(), tree(t, project))
				requireNoControlFiles(t, root)
			} else if outcome == memorystorage.CommitOutcomeUncertain {
				// Preparation may already have created the new files' empty directories.
				require.Equal(t, onlyFiles(stateBefore()), onlyFiles(tree(t, project)),
					"nothing is applied before the commit is durable")
			}

			reader := openTest(t, root)
			latest, err := reader.Read(t.Context(), txnProject, txnRoot+"latest", 0, -1)
			require.NoError(t, err)
			if published {
				require.Equal(t, "one", latest, "a read must observe a published commit")
				require.Equal(t, stateAfter(), tree(t, project))
			} else {
				require.Equal(t, "zero", latest)
				require.NoError(t, changeAll(t.Context(), reader, "one"))
				require.Equal(t, stateAfter(), tree(t, project))
			}
			requireNoControlFiles(t, root)
		})
	}
}

// TestTransactionCrashAtEveryStep kills a real process at each step.
func TestTransactionCrashAtEveryStep(t *testing.T) {
	const rootVariable, stepVariable = "GO_UTILS_TXN_CRASH_ROOT", "GO_UTILS_TXN_CRASH_STEP"
	if root := os.Getenv(rootVariable); root != "" {
		count := -1
		ctx := fault.With(context.Background(), func(string, string) error {
			if count++; fmt.Sprint(count) == os.Getenv(stepVariable) {
				os.Exit(29)
			}
			return nil
		})
		require.NoError(t, changeAll(ctx, openTest(t, root), "one"))
		return
	}
	steps := protocolSteps(t)
	commitPoint := slices.IndexFunc(steps, func(step string) bool { return strings.HasPrefix(step, "published ") })
	committed := 0
	for at, name := range steps {
		t.Run(fmt.Sprintf("%02d %s", at, name), func(t *testing.T) {
			t.Parallel()
			root := seedRoot(t)
			command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestTransactionCrashAtEveryStep$")
			command.Env = append(os.Environ(), rootVariable+"="+root, fmt.Sprintf("%s=%d", stepVariable, at))
			output, err := command.CombinedOutput()
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit, string(output))
			require.Equal(t, 29, exit.ExitCode(), string(output))

			reader := openTest(t, root)
			latest, err := reader.Read(t.Context(), txnProject, txnRoot+"latest", 0, -1)
			require.NoError(t, err)
			state := tree(t, filepath.Join(root, txnProject))
			require.Equal(t, at >= commitPoint, latest == "one", "a published transaction must survive")
			if latest == "one" {
				require.Equal(t, stateAfter(), state)
				return
			}
			// Unpublished work may only leave empty new directories behind.
			for directory, body := range state {
				if _, known := stateBefore()[directory]; !known {
					require.Equalf(t, "/", body, "unexpected file %s", directory)
					delete(state, directory)
				}
			}
			require.Equal(t, stateBefore(), state)
			require.NoError(t, changeAll(t.Context(), reader, "one"))
			require.Equal(t, stateAfter(), tree(t, filepath.Join(root, txnProject)))
		})
	}
	for _, name := range steps {
		if strings.HasPrefix(name, "applied ") {
			committed++
		}
	}
	require.Equal(t, 4, committed, "every changed file must have its own steps")
}

// TestRecoveryIsRepeatable fails recovery itself at every step, repeatedly. It
// must rewrite the journal before changing data and converge to one effect.
func TestRecoveryIsRepeatable(t *testing.T) {
	root := seedRoot(t)
	var recovery []string
	interrupted := func(at int) error {
		count := -1
		ctx := fault.With(t.Context(), func(step, target string) error {
			if count++; count == at {
				return errInjected
			}
			recovery = append(recovery, step)
			return nil
		})
		return openTest(t, root).Transaction(ctx, txnProject, txnSession, func(memorystorage.Engine) error { return nil })
	}
	ctx := fault.With(t.Context(), func(step, _ string) error {
		if step == "published" {
			return errInjected
		}
		return nil
	})
	require.Error(t, changeAll(ctx, openTest(t, root), "one"))
	replays := 0
	for at := 0; ; at++ {
		recovery = nil
		err := interrupted(at)
		if first := slices.Index(recovery, "apply"); first >= 0 {
			replays++
			published := slices.Index(recovery, "published")
			require.True(t, published >= 0 && published < first, "the journal must be written again before any data")
		}
		if err == nil {
			break
		} else {
			require.ErrorIs(t, err, errInjected)
			_, published := memorystorage.PublishedCommit(err)
			require.False(t, published, "the failed transaction itself published nothing")
		}
	}
	require.Greater(t, replays, 4, "recovery must be interrupted during and after the replay")
	require.NotContains(t, recovery, "apply", "a journal marked as retired is not replayed")
	require.Equal(t, stateAfter(), tree(t, filepath.Join(root, txnProject)))
	requireNoControlFiles(t, root)
	recovery = nil
	require.NoError(t, interrupted(-2))
	require.Empty(t, recovery, "a recovered session needs no further recovery")
}

// TestUncertainCommitNeedsDurabilityConfirmation keeps failing the directory
// flush that follows publication. No later call may acknowledge the commit until
// it has been made durable, including a retry that makes no changes itself.
func TestUncertainCommitNeedsDurabilityConfirmation(t *testing.T) {
	for _, first := range []bool{true, false} {
		t.Run(fmt.Sprintf("first_%t", first), func(t *testing.T) {
			root := t.TempDir()
			if !first {
				require.NoError(t, changeAll(t.Context(), openTest(t, root), "zero"))
			}
			broken := fault.With(t.Context(), func(step, _ string) error {
				if step == "sync-dir" {
					return errInjected
				}
				return nil
			})
			err := changeAll(broken, openTest(t, root), "one")
			outcome, published := memorystorage.PublishedCommit(err)
			require.True(t, published)
			require.Equal(t, memorystorage.CommitOutcomeUncertain, outcome)

			retry := openTest(t, root)
			noChange := func(memorystorage.Engine) error { return nil }
			for range 2 {
				require.ErrorIs(t, retry.Transaction(broken, txnProject, txnSession, noChange), errInjected)
				require.NoFileExists(t, filepath.Join(root, txnProject, "memory", "s", "deep", "one", "log"),
					"nothing may be applied before the commit is durable")
			}
			require.NoError(t, openTest(t, root).Transaction(t.Context(), txnProject, txnSession, noChange))
			require.Equal(t, "one\n", tree(t, filepath.Join(root, txnProject))["memory/s/deep/one/log"])
			requireNoControlFiles(t, root)
		})
	}
}

// TestReplayRepairsTornFiles rewrites data even where a file already looks
// complete, because its bytes might exist only in the page cache.
func TestReplayRepairsTornFiles(t *testing.T) {
	for name, torn := range map[string][2]string{
		"untouched": {"zero\n", "zero"}, "partial": {"zero\non", ""}, "complete": {"zero\none\n", "one"},
		"zeroed": {"zero\n\x00\x00\x00\x00", "\x00\x00\x00"},
	} {
		t.Run(name, func(t *testing.T) {
			root := seedRoot(t)
			ctx := fault.With(t.Context(), func(step, _ string) error {
				if step == "published" {
					return errInjected
				}
				return nil
			})
			require.Error(t, changeAll(ctx, openTest(t, root), "one"))
			session := filepath.Join(root, txnProject, "memory", "s")
			require.NoError(t, os.WriteFile(filepath.Join(session, "log"), []byte(torn[0]), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(session, "latest"), []byte(torn[1]), 0o600))
			synced := map[string]bool{}
			ctx = fault.With(t.Context(), func(step, target string) error {
				synced[step+" "+target] = true
				return nil
			})
			_, err := openTest(t, root).Stat(ctx, txnProject, txnRoot+"log")
			require.NoError(t, err)
			require.Equal(t, stateAfter(), tree(t, filepath.Join(root, txnProject)))
			require.True(t, synced["sync "+txnRoot+"log"] && synced["sync "+txnRoot+"latest"])
		})
	}
}

// TestReplayPreservesForeignAppends never overwrites bytes written outside the
// protocol, and adds its own data once however often it is replayed.
func TestReplayPreservesForeignAppends(t *testing.T) {
	change := txn.Change{Path: "/log", Kind: txn.KindAppend, Data: "new\n", BaseExists: true, BaseSize: 5, BaseTail: "base\n"}
	for name, test := range map[string]struct{ before, after string }{
		"normal":              {"base\n", "base\nnew\n"},
		"shorter foreign":     {"base\nno\n", "base\nno\nnew\n"},
		"foreign after ours":  {"base\nnew\nforeign\n", "base\nnew\nforeign\n"},
		"foreign before ours": {"base\nforeign\n", "base\nforeign\nnew\n"},
		"base truncated":      {"ba", "banew\n"},
		"base replaced":       {"other\n", "other\nnew\n"},
		"base zeroed":         {"\x00\x00\x00\x00\x00", "\x00\x00\x00\x00\x00new\n"},
		"file missing":        {"", "new\n"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			engine := openTest(t, dir)
			root, err := engine.openProjectRoot(txnProject, true)
			require.NoError(t, err)
			defer func() { require.NoError(t, root.Close()) }()
			if test.before != "" {
				require.NoError(t, root.WriteFile("log", []byte(test.before), 0o600))
			}
			for range 3 {
				require.NoError(t, engine.applyChange(t.Context(), root, change))
				body, err := root.ReadFile("log")
				require.NoError(t, err)
				require.Equal(t, test.after, string(body))
			}
		})
	}
}

// TestOrdinaryWriteIsNotUndoneByReplay completes a pending transaction before an
// ordinary write or delete, for one session and for a whole project.
func TestOrdinaryWriteIsNotUndoneByReplay(t *testing.T) {
	for _, operation := range []string{"write", "delete", "delete all"} {
		t.Run(operation, func(t *testing.T) {
			root := seedRoot(t)
			ctx := fault.With(t.Context(), func(step, _ string) error {
				if step == "apply" {
					return errInjected
				}
				return nil
			})
			require.Error(t, changeAll(ctx, openTest(t, root), "one"))
			engine := openTest(t, root)
			want := stateAfter()
			switch operation {
			case "write":
				require.NoError(t, engine.Write(t.Context(), txnProject, txnRoot+"latest", "newer", memorystorage.WriteModeTruncate, 0))
				want["memory/s/latest"] = "newer"
			case "delete":
				require.NoError(t, engine.Delete(t.Context(), txnProject, txnRoot+"latest", false))
				delete(want, "memory/s/latest")
			case "delete all":
				require.NoError(t, engine.Delete(t.Context(), txnProject, "/memory", true))
				want = map[string]string{".": "/"}
			}
			requireNoControlFiles(t, root)
			_, err := openTest(t, root).Stat(t.Context(), txnProject, txnRoot+"latest")
			require.NoError(t, err)
			require.Equal(t, want, tree(t, filepath.Join(root, txnProject)))
		})
	}
}
