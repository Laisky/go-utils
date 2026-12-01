package local

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v6/agents/memory/internal/fault"
	"github.com/Laisky/go-utils/v6/agents/memory/internal/txn"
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
		}
		return errors.Join(err, errors.Wrap(file.Close(), "close file"))
	}
	directory := path.Dir(name)
	if err := p.createDirectory(directory); err != nil {
		return err
	}
	if _, ok := p.probed[directory]; ok {
		return nil
	}
	// The name is fixed, so a probe left by a crash is replaced and removed. The
	// session lock prevents concurrent use.
	probe := path.Join(directory, ".memory-txn-probe")
	file, err := p.root.OpenFile(probe, os.O_CREATE|os.O_WRONLY, p.engine.filePerm)
	if err != nil {
		return errors.Wrap(err, "check directory write access")
	}
	if err = errors.Join(file.Close(), p.root.Remove(probe)); err != nil {
		return errors.Wrap(err, "remove directory write probe")
	}
	p.probed[directory] = struct{}{}
	return nil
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
	if change.Kind == txn.KindAppend {
		flags = os.O_CREATE | os.O_RDWR
	}
	file, err := root.OpenFile(name, flags, engine.filePerm)
	if err != nil {
		return errors.Wrap(err, "open file")
	}
	return finishFile(ctx, file, change.Path, func() error {
		offset := int64(0)
		if change.Kind == txn.KindAppend {
			if offset, err = appendOffset(file, change); err != nil {
				return err
			}
		}
		_, writeErr := file.WriteAt([]byte(change.Data), offset)
		return errors.Wrap(writeErr, "write file")
	})
}

// appendOffset returns where to place, or place again, appended data: normally
// the end of the original content. That replaces whatever an interrupted attempt
// left there. If the original content is no longer in place, or more was added,
// something outside the protocol changed the file. Then no existing byte is
// overwritten, and the data is added once. The size alone cannot tell these cases
// apart, because adding the data can bring a truncated file back to a normal size.
func appendOffset(file *os.File, change txn.Change) (int64, error) {
	info, err := file.Stat()
	if err != nil {
		return 0, errors.Wrap(err, "stat file")
	}
	size, length := info.Size(), int64(len(change.Data))
	tail, err := readAt(file, change.BaseSize-int64(len(change.BaseTail)), int64(len(change.BaseTail)))
	if err != nil {
		return 0, err
	}
	if tail == change.BaseTail && size >= change.BaseSize && size <= change.BaseSize+length {
		return change.BaseSize, nil
	}
	for _, offset := range []int64{change.BaseSize, size - length} {
		if offset < 0 || offset+length > size {
			continue
		}
		body, readErr := readAt(file, offset, length)
		if readErr != nil {
			return 0, readErr
		}
		if body == change.Data {
			return offset, nil
		}
	}
	return size, nil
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
