package memory

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Laisky/go-utils/v6/agents/files"
	"github.com/Laisky/go-utils/v6/agents/internal/fileiotest"
	"github.com/Laisky/go-utils/v6/agents/memory/internal/fault"
	storageengine "github.com/Laisky/go-utils/v6/agents/memory/storage"
)

// releasedStorage changes files like local storage without transactions: directly,
// with O_APPEND, and without locks or journals.
type releasedStorage struct{ root string }

var _ storageengine.Engine = releasedStorage{}

// name returns the file for a storage path.
func (s releasedStorage) name(project, target string) string {
	return filepath.Join(s.root, project, filepath.FromSlash(target))
}

// Write creates, replaces or extends a file.
func (s releasedStorage) Write(
	_ context.Context, project, target, content string, mode storageengine.WriteMode, _ int64,
) error {
	name, flags := s.name(project, target), os.O_CREATE|os.O_WRONLY|os.O_TRUNC
	if mode == storageengine.WriteModeAppend {
		flags = os.O_CREATE | os.O_WRONLY | os.O_APPEND
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(name, flags, 0o600)
	if err != nil {
		return err
	}
	if _, err = file.WriteString(content); err != nil {
		return err
	}
	return file.Close()
}

// Read returns a complete file, which is the only range the engine needs here.
func (s releasedStorage) Read(_ context.Context, project, target string, _, _ int64) (string, error) {
	body, err := os.ReadFile(s.name(project, target))
	if os.IsNotExist(err) {
		return "", nil
	}
	return string(body), err
}

// Stat describes a path.
func (s releasedStorage) Stat(_ context.Context, project, target string) (storageengine.FileInfo, error) {
	info, err := os.Stat(s.name(project, target))
	if os.IsNotExist(err) {
		return storageengine.FileInfo{Path: target}, nil
	}
	if err != nil {
		return storageengine.FileInfo{}, err
	}
	found := storageengine.FileInfo{Path: target, Exists: true, Type: storageengine.FileTypeFile, SizeBytes: info.Size()}
	if info.IsDir() {
		found.Type = storageengine.FileTypeDirectory
	}
	return found, nil
}

// List returns all files below a path.
func (s releasedStorage) List(
	_ context.Context, project, target string, _, _ int,
) (found []storageengine.FileInfo, more bool, err error) {
	err = filepath.WalkDir(s.name(project, target), func(name string, entry fs.DirEntry, err error) error {
		if os.IsNotExist(err) || err == nil && entry.IsDir() {
			return nil
		}
		relative := strings.TrimPrefix(filepath.ToSlash(name), filepath.ToSlash(filepath.Join(s.root, project)))
		found = append(found, storageengine.FileInfo{Path: relative, Exists: true, Type: storageengine.FileTypeFile})
		return err
	})
	return found, false, err
}

// Search finds nothing.
func (releasedStorage) Search(context.Context, string, string, string, int) ([]storageengine.FileChunk, error) {
	return nil, nil
}

// Delete removes a path.
func (s releasedStorage) Delete(_ context.Context, project, target string, _ bool) error {
	return os.RemoveAll(s.name(project, target))
}

// rollingUpgrade is a storage root that an old and a new version use together.
type rollingUpgrade struct {
	t    *testing.T
	root string
}

// engine opens the old or the new version at a given time.
func (r rollingUpgrade) engine(old bool, now time.Time) *StandardEngine {
	r.t.Helper()
	var backend storageengine.Engine = releasedStorage{r.root}
	if !old {
		backend = newDefaultLocal(r.t, r.root)
	}
	engine, err := NewEngine(backend, Config{TimeNow: func() time.Time { return now }})
	require.NoError(r.t, err)
	return engine
}

// save saves a turn with a text that contains a fact.
func (r rollingUpgrade) save(ctx context.Context, old bool, now time.Time, turn, text string) error {
	r.t.Helper()
	in := regressionTurn(turn, text)
	in.Project, in.SessionID = recoveryProject, recoverySession
	return r.engine(old, now).AfterTurn(ctx, in)
}

// recall returns the IDs of the facts that the new version recalls.
func (r rollingUpgrade) recall(ctx context.Context) ([]string, error) {
	r.t.Helper()
	out, err := r.engine(false, recoveryTime).BeforeTurn(ctx, BeforeTurnInput{
		Project: recoveryProject, SessionID: recoverySession, TurnID: "query",
		CurrentInput: recoveryInput("hello").InputItems,
	})
	return out.RecallFactIDs, err
}

// path returns the file of a storage path.
func (r rollingUpgrade) path(target string) string {
	return releasedStorage{r.root}.name(recoveryProject, target)
}

// failAt fails each step with this name whose target contains part.
func failAt(t *testing.T, step, part string) context.Context {
	t.Helper()
	return fault.With(t.Context(), func(current, target string) error {
		if current == step && strings.Contains(target, part) {
			return errBackendFault
		}
		return nil
	})
}

// TestInterruptedRecallKeepsNewerIndex interrupts a recall that stores a new or
// rebuilt index. Recovery must not replace what an old instance saved since.
func TestInterruptedRecallKeepsNewerIndex(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		upgrade := rollingUpgrade{t, t.TempDir()}
		want := []string{"user_name", "user_preference"}
		if damaged {
			require.NoError(t, upgrade.save(t.Context(), true, recoveryTime, "one", "my name is bob"))
			require.NoError(t, os.WriteFile(upgrade.path(activeFactsIndexPath(recoverySession)), []byte("{"), 0o600))
		}
		_, err := upgrade.recall(failAt(t, "published", ""))
		require.ErrorIs(t, err, errBackendFault)
		if !damaged {
			require.NoError(t, upgrade.save(t.Context(), true, recoveryTime, "one", "my name is bob"))
		}
		require.NoError(t, upgrade.save(t.Context(), true, recoveryTime, "two", "i prefer tea"))
		require.NoError(t, upgrade.save(t.Context(), false, recoveryTime, "three", "hello"))
		ids, err := upgrade.recall(t.Context())
		require.NoError(t, err)
		require.ElementsMatch(t, want, ids, "damaged index: %t", damaged)
	}
}

// TestInterruptedWorkKeepsSessionDeleted interrupts work that only adds files.
// Recovery must not restore anything after an old instance deleted the session.
func TestInterruptedWorkKeepsSessionDeleted(t *testing.T) {
	later := recoveryTime.AddDate(0, 0, 3)
	for name, interrupt := range map[string]func(upgrade rollingUpgrade) error{
		"metrics": func(upgrade rollingUpgrade) error {
			_, err := upgrade.recall(failAt(t, "published", ""))
			return err
		},
		"rebuilt index": func(upgrade rollingUpgrade) error {
			require.NoError(t, os.WriteFile(upgrade.path(activeFactsIndexPath(recoverySession)), []byte("{"), 0o600))
			_, err := upgrade.recall(failAt(t, "published", ""))
			return err
		},
		"archive": func(upgrade rollingUpgrade) error {
			return upgrade.engine(false, later).RunMaintenance(
				failAt(t, "apply", "/events/archive/2026"), recoveryProject, recoverySession)
		},
	} {
		t.Run(name, func(t *testing.T) {
			upgrade := rollingUpgrade{t, t.TempDir()}
			require.NoError(t, upgrade.save(t.Context(), true, recoveryTime, "one", "my name is bob"))
			require.ErrorIs(t, interrupt(upgrade), errBackendFault)
			require.NoError(t, releasedStorage{upgrade.root}.Delete(t.Context(), recoveryProject, "/memory/"+recoverySession, true))
			_, _, err := newDefaultLocal(t, upgrade.root).List(t.Context(), recoveryProject, "/memory", 8, 100)
			require.NoError(t, err)
			require.NoDirExists(t, upgrade.path("/memory/"+recoverySession))
			ids, err := upgrade.recall(t.Context())
			require.NoError(t, err)
			require.Empty(t, ids)
		})
	}
}

// TestInterruptedFirstRecallRestoresNothing interrupts the first recall of a new
// session, which only adds optional files. An old instance then uses and deletes
// that session.
func TestInterruptedFirstRecallRestoresNothing(t *testing.T) {
	upgrade := rollingUpgrade{t, t.TempDir()}
	_, err := upgrade.recall(failAt(t, "published", ""))
	require.ErrorIs(t, err, errBackendFault)
	require.NoError(t, upgrade.save(t.Context(), true, recoveryTime, "one", "my name is bob"))
	require.NoError(t, releasedStorage{upgrade.root}.Delete(t.Context(), recoveryProject, "/memory/"+recoverySession, true))
	_, _, err = newDefaultLocal(t, upgrade.root).List(t.Context(), recoveryProject, "/memory", 8, 100)
	require.NoError(t, err)
	require.NoDirExists(t, upgrade.path("/memory/"+recoverySession))
}

// TestInterruptedSweepKeepsNewRecord interrupts a sweep that leaves one record,
// which alone is a valid JSON document. A record that an old instance then adds
// must not make the file look damaged.
func TestInterruptedSweepKeepsNewRecord(t *testing.T) {
	first, second, sweep := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC),
		time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC), time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC)
	shard := tierFactsShardPath(recoverySession, memoryTierL2, sweep)
	for _, step := range []string{"apply", "applied", "retire"} {
		upgrade := rollingUpgrade{t, t.TempDir()}
		require.NoError(t, upgrade.save(t.Context(), false, first, "one", "i like tea"))
		require.NoError(t, upgrade.save(t.Context(), false, second, "two", "i like coffee"))
		reached := false
		ctx := fault.With(t.Context(), func(current, target string) error {
			if reached = reached || current == "apply" && target == shard; reached && current == step {
				return errBackendFault
			}
			return nil
		})
		require.ErrorIs(t, upgrade.engine(false, sweep).RunMaintenance(ctx, recoveryProject, recoverySession), errBackendFault)
		require.NoError(t, upgrade.save(t.Context(), true, sweep, "three", "this week i need milk"))
		_, err := upgrade.recall(t.Context())
		require.NoError(t, err)
		body, err := os.ReadFile(upgrade.path(shard))
		require.NoError(t, err)
		require.Contains(t, string(body), `"source_turn_id":"three"`, step)
	}
}

// TestRecallWithoutTransactionCannotWrite lets a pending turn become applicable at
// each point of a recall without a transaction. An index that the recall rebuilt
// before that point must not replace the one of that turn.
func TestRecallWithoutTransactionCannotWrite(t *testing.T) {
	recovered := 0
	for failures := range 25 {
		upgrade := rollingUpgrade{t, t.TempDir()}
		require.ErrorIs(t, upgrade.save(failAt(t, "apply", ""), false, recoveryTime, "one", "my name is bob"), errBackendFault)
		attempts := 0
		ctx := fault.With(t.Context(), func(step, _ string) error {
			if step == "apply" {
				if attempts++; attempts <= failures {
					return errBackendFault
				}
			}
			return nil
		})
		_, err := upgrade.recall(ctx)
		require.NoError(t, err)
		if attempts > failures {
			recovered++
		}
		require.NoError(t, upgrade.save(t.Context(), false, recoveryTime, "two", "i prefer tea"))
		ids, err := upgrade.recall(t.Context())
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"user_name", "user_preference"}, ids, "%d failures", failures)
	}
	require.Greater(t, recovered, 5, "the pending turn must become applicable at several points")
	require.Less(t, recovered, 25, "the pending turn must also stay pending")
}

// TestSummariesWithoutWriteAccess lists existing summaries with a read-only key,
// and while a local commit cannot be applied.
func TestSummariesWithoutWriteAccess(t *testing.T) {
	list := func(ctx context.Context, engine *StandardEngine) error {
		found, err := engine.ListDirWithAbstract(
			ctx, recoveryProject, recoverySession, sessionBasePath(recoverySession)+"/meta", 1, 10)
		if err == nil {
			require.NotEmpty(t, found)
		}
		return err
	}
	server := fileiotest.New()
	writer, err := NewEngine(newDefaultMCP(t, server), recoveryConfig())
	require.NoError(t, err)
	require.NoError(t, writer.AfterTurn(t.Context(), recoveryInput("one")))
	server.Fault = func(_ context.Context, call fileiotest.Call) error {
		if !call.Applied && (call.Tool == "file_write" || call.Tool == "file_delete") {
			return &files.ToolError{Code: files.ErrorCodePermissionDenied, Message: "refused"}
		}
		return nil
	}
	reader, err := NewEngine(newDefaultMCP(t, server), recoveryConfig())
	require.NoError(t, err)
	require.NoError(t, list(t.Context(), reader))

	upgrade := rollingUpgrade{t, t.TempDir()}
	require.NoError(t, upgrade.save(t.Context(), false, recoveryTime, "one", "my name is bob"))
	require.ErrorIs(t, upgrade.save(failAt(t, "apply", ""), false, recoveryTime, "two", "i prefer tea"), errBackendFault)
	require.NoError(t, list(failAt(t, "apply", ""), upgrade.engine(false, recoveryTime)))
}

// TestRecallWithoutControlFiles recalls although the control directory, or a lock
// file in it, cannot be created. A full disk has the same effect. Saving a turn
// returns the error and changes nothing.
func TestRecallWithoutControlFiles(t *testing.T) {
	for _, blocked := range []string{"@memory-txn", "@memory-txn/" + recoveryProject, "@memory-txn/" + recoveryProject + "/project.lock/x"} {
		upgrade := rollingUpgrade{t, t.TempDir()}
		require.NoError(t, upgrade.save(t.Context(), true, recoveryTime, "one", "my name is bob"))
		target := filepath.Join(upgrade.root, filepath.FromSlash(blocked))
		if strings.HasSuffix(blocked, "/x") { // A directory cannot be opened as a lock file.
			require.NoError(t, os.MkdirAll(target, 0o700))
		} else {
			require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o700))
			require.NoError(t, os.WriteFile(target, nil, 0o600))
		}
		ids, err := upgrade.recall(t.Context())
		require.NoError(t, err, blocked)
		require.Equal(t, []string{"user_name"}, ids)
		before, err := os.ReadFile(upgrade.path(legacyLogPath(recoverySession)))
		require.NoError(t, err)
		require.Error(t, upgrade.save(t.Context(), false, recoveryTime, "two", "i prefer tea"))
		after, err := os.ReadFile(upgrade.path(legacyLogPath(recoverySession)))
		require.NoError(t, err)
		require.Equal(t, string(before), string(after))
	}
}
