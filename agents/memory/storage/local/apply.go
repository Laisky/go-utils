package local

import (
	"context"
	"crypto/rand"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/Laisky/errors/v2"
	"github.com/Laisky/zap"

	"github.com/Laisky/go-utils/v7/agents/memory/internal/fault"
	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
	"github.com/Laisky/go-utils/v7/log"
)

// baseTailBytes is how much original content identifies an appended file's end.
const baseTailBytes = 64

// preparation finds permission and file-type problems before the commit point,
// while the transaction can still be abandoned.
type preparation struct {
	engine *Engine
	root   *os.Root
	// base is the session's directory. Its parents are shared with other
	// sessions, so they are never removed again.
	base    string
	created []string
	probed  map[string]struct{}
	opened  []fs.FileInfo
}

// run checks every change and creates the directories that new files need. It
// drops optional changes that cannot be applied.
func (p *preparation) run(changes []txn.Change) ([]txn.Change, error) {
	p.probed = map[string]struct{}{}
	kept := make([]txn.Change, 0, len(changes))
	for _, change := range changes {
		if err := p.check(&change); err != nil {
			if change.Optional {
				continue
			}
			return nil, errors.Wrapf(err, "check %s", change.Path)
		}
		kept = append(kept, change)
	}
	for index, change := range kept {
		if change.Kind != txn.KindDelete {
			continue
		}
		// Changing one name of a file also changes what its other names show, so
		// the original content of a deleted name then proves nothing.
		info, err := p.root.Stat(relative(change.Path))
		isSame := func(other fs.FileInfo) bool { return os.SameFile(info, other) }
		if err != nil || slices.ContainsFunc(p.opened, isSame) {
			kept[index].BaseSum = ""
		}
	}
	return kept, nil
}

// check verifies write access to an existing file, or to the directory whose
// entries the change adds or removes, and records the end of a file that will be
// appended to. It does not modify existing files.
func (p *preparation) check(change *txn.Change) error {
	name := relative(change.Path)
	if change.BaseExists && change.Kind != txn.KindDelete {
		flags := os.O_WRONLY
		if change.Kind == txn.KindAppend {
			flags = os.O_RDWR
		}
		file, err := p.root.OpenFile(name, flags, 0)
		if err != nil {
			return errors.Wrap(err, "open file for writing")
		}
		if err = p.checkAlias(file); err != nil {
			return errors.Join(err, errors.Wrap(file.Close(), "close file"))
		}
		if change.Kind == txn.KindAppend {
			length := min(change.BaseSize, baseTailBytes)
			change.BaseTail, err = readAt(file, change.BaseSize-length, length)
		} else {
			change.BaseSum = p.sum(name)
		}
		return errors.Join(err, errors.Wrap(file.Close(), "close file"))
	}
	if change.BaseExists {
		change.BaseSum = p.sum(name)
	}
	directory := path.Dir(name)
	if err := p.createDirectory(directory); err != nil {
		return err
	}
	if _, ok := p.probed[directory]; ok {
		return nil
	}
	if err := p.probeDirectory(directory); err != nil {
		return err
	}
	p.probed[directory] = struct{}{}
	return nil
}

// probeDirectory verifies that entries can be created and removed without
// touching any pre-existing entry. Even the old fixed probe name may belong
// to the user, so there is no cleanup by name or prefix.
func (p *preparation) probeDirectory(directory string) error {
	const attempts = 10
	for range attempts {
		probe := path.Join(directory, ".memory-txn-probe-"+rand.Text())
		file, err := p.root.OpenFile(probe, os.O_CREATE|os.O_EXCL|os.O_WRONLY, p.engine.filePerm)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return errors.Wrap(err, "check directory write access")
		}
		return errors.Wrap(errors.Join(file.Close(), p.root.Remove(probe)), "remove directory write probe")
	}
	return errors.Wrap(fs.ErrExist, "allocate unique directory write probe")
}

// sum returns the sum of a file's content, or "" if it cannot be read, because a
// transaction needs only write access to replace or delete it.
func (p *preparation) sum(name string) string {
	file, err := p.root.Open(name)
	sum := ""
	if err == nil {
		sum, err = contentSum(file)
		_ = file.Close()
	}
	if err != nil {
		log.Shared.Debug("memory file was not identified", zap.Error(err))
		return ""
	}
	return sum
}

// checkAlias rejects changing one file through two names, such as hard links or
// symbolic links. Both changes would start from the same original content, so
// one of them would be lost.
func (p *preparation) checkAlias(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return errors.Wrap(err, "stat file")
	}
	for _, other := range p.opened {
		if os.SameFile(info, other) {
			return errors.New("transaction changes one file through two names")
		}
	}
	p.opened = append(p.opened, info)
	return nil
}

// createDirectory creates missing ancestors, recording those it created.
func (p *preparation) createDirectory(directory string) error {
	if directory == "." {
		return nil
	}
	info, err := p.root.Stat(directory)
	if err == nil {
		if !info.IsDir() {
			return errors.New("parent is not a directory")
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return errors.Wrap(err, "inspect parent directory")
	}
	if err = p.createDirectory(path.Dir(directory)); err != nil {
		return err
	}
	if err = p.root.Mkdir(directory, p.engine.dirPerm); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil
		}
		return errors.Wrap(err, "create parent directory")
	}
	if directory == p.base || strings.HasPrefix(directory, p.base+"/") {
		p.created = append(p.created, directory)
	}
	return nil
}

// undo removes the directories that run created, if they are still empty.
func (p *preparation) undo() error {
	var result error
	for index := len(p.created) - 1; index >= 0; index-- {
		if err := p.root.Remove(p.created[index]); err != nil && !errors.Is(err, fs.ErrNotExist) {
			result = errors.Join(result, errors.Wrap(err, "remove unused directory"))
		}
	}
	return result
}

// apply makes every change visible and durable. It is safe to repeat, and keeps
// the inode and permissions of existing files. Telemetry failures are ignored.
func (engine *Engine) apply(ctx context.Context, root *os.Root, changes []txn.Change) error {
	entries := map[string]struct{}{}
	for _, change := range changes {
		err := fault.Check(ctx, "apply", change.Path)
		if err == nil {
			err = engine.applyChange(ctx, root, change)
		}
		if err == nil {
			err = fault.Check(ctx, "applied", change.Path)
		}
		if err != nil {
			if change.Optional {
				continue
			}
			return errors.Wrapf(err, "apply %s", change.Path)
		}
		switch {
		case change.Kind == txn.KindDelete:
			entries[path.Dir(relative(change.Path))] = struct{}{}
		case !change.BaseExists:
			for directory := path.Dir(relative(change.Path)); directory != "."; directory = path.Dir(directory) {
				entries[directory] = struct{}{}
			}
			entries["."] = struct{}{}
		}
	}
	if len(entries) == 0 {
		return nil
	}
	directories := make([]string, 0, len(entries))
	for directory := range entries {
		directories = append(directories, directory)
	}
	sort.Slice(directories, func(i, j int) bool { return len(directories[i]) > len(directories[j]) })
	for _, directory := range directories {
		if err := syncAt(ctx, root, directory); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return syncAt(ctx, engine.root, ".")
}

// applyChange rewrites and flushes one file, or removes it.
func (engine *Engine) applyChange(ctx context.Context, root *os.Root, change txn.Change) error {
	name := relative(change.Path)
	if change.Kind == txn.KindDelete {
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errors.Wrap(err, "remove file")
		}
		return nil
	}
	if directory := path.Dir(name); directory != "." {
		if err := root.MkdirAll(directory, engine.dirPerm); err != nil {
			return errors.Wrap(err, "create parent directories")
		}
	}
	flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	offset := int64(0)
	if change.Kind == txn.KindAppend {
		var err error
		if offset, err = engine.appendOffset(root, name, change); err != nil {
			return err
		}
		if flags = os.O_CREATE | os.O_WRONLY; offset < 0 {
			flags |= os.O_APPEND
		}
	}
	file, err := root.OpenFile(name, flags, engine.filePerm)
	if err != nil {
		return errors.Wrap(err, "open file")
	}
	return finishFile(ctx, file, change.Path, func() error {
		var writeErr error
		if offset < 0 {
			_, writeErr = file.WriteString(change.Data)
		} else {
			_, writeErr = file.WriteAt([]byte(change.Data), offset)
		}
		return errors.Wrap(writeErr, "write file")
	})
}

// appendOffset returns where an earlier attempt placed appended data, completely
// or in part, so that the same bytes are written again. Otherwise it returns -1.
// The system must then position the data, because an older version can append to
// the file at the same time, without locks. Existing data of another program is
// never overwritten.
func (engine *Engine) appendOffset(root *os.Root, name string, change txn.Change) (int64, error) {
	file, err := root.OpenFile(name, os.O_CREATE|os.O_RDWR, engine.filePerm)
	if err != nil {
		return 0, errors.Wrap(err, "open file")
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return 0, errors.Wrap(err, "stat file")
	}
	kept, placed, err := inspectAppend(file, info.Size(), change)
	if err != nil || placed {
		return change.BaseSize, err
	}
	// Another program may have written first. Equal data that belongs to the
	// original content is older.
	offset, first := info.Size()-int64(len(change.Data)), int64(0)
	if kept {
		first = change.BaseSize
	}
	if offset < first || change.Data == "" {
		return -1, nil
	}
	end, err := readAt(file, offset, int64(len(change.Data)))
	if err != nil || end != change.Data {
		return -1, err
	}
	return offset, nil
}

// readAt returns up to length bytes at offset, or fewer at the end of the file.
func readAt(file *os.File, offset, length int64) (string, error) {
	body := make([]byte, length)
	count, err := file.ReadAt(body, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", errors.Wrap(err, "read file")
	}
	return string(body[:count]), nil
}

// relative converts a canonical storage path to a name below the project root.
func relative(storagePath string) string { return strings.TrimPrefix(storagePath, "/") }
