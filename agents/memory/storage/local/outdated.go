package local

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v7/agents/memory/internal/txn"
)

// contentSum identifies the complete content of a file.
func contentSum(file io.Reader) (string, error) {
	sum := sha256.New()
	_, err := io.Copy(sum, file)
	return hex.EncodeToString(sum.Sum(nil)), errors.Wrap(err, "identify file")
}

// checkPending returns the changes of a pending transaction that can be applied,
// or outdated if another program has changed one of its files or deleted its
// session. Only a program without transactions can do that, such as an older
// version during an upgrade. Applying the transaction could then overwrite newer
// data or restore deleted data. An optional change, such as a rebuilt index, only
// saves work. It is left out if its file has changed or does not exist.
func (engine *Engine) checkPending(
	project string, record txn.Record,
) (changes []txn.Change, outdated bool, err error) {
	root, err := engine.openProjectRoot(project, false)
	if errors.Is(err, errProjectRootNotFound) || err == nil && root == nil {
		return nil, true, nil // The whole project was deleted.
	}
	if err != nil {
		return nil, false, errors.Wrap(err, "open project root")
	}
	defer func() { _ = root.Close() }()
	_, err = root.Stat(relative(txn.SessionRoot(record.Session)))
	if record.Existing && errors.Is(err, fs.ErrNotExist) {
		return nil, true, nil
	}
	for _, change := range record.Changes {
		expected, err := isExpected(root, change)
		if change.Optional {
			_, statErr := root.Stat(relative(change.Path))
			if expected = expected && err == nil && statErr == nil; !expected {
				continue
			}
		} else if err != nil || !expected {
			return nil, err == nil, err
		}
		changes = append(changes, change)
	}
	return changes, false, nil
}

// isExpected reports whether a file shows its original content, the applied
// change or an interrupted attempt to apply it. Newer data may follow an append.
func isExpected(root *os.Root, change txn.Change) (bool, error) {
	file, err := root.Open(relative(change.Path))
	if errors.Is(err, fs.ErrNotExist) {
		return change.Kind == txn.KindDelete || !change.BaseExists, nil
	}
	if errors.Is(err, syscall.ENOTDIR) {
		return false, nil // A directory was replaced by a file.
	}
	if errors.Is(err, fs.ErrPermission) {
		return true, nil // It was not readable before the transaction either.
	}
	if err != nil {
		return false, errors.Wrap(err, "open file")
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return false, errors.Wrap(err, "stat file")
	}
	if !info.Mode().IsRegular() {
		return false, nil
	}
	if change.Kind == txn.KindAppend {
		kept, placed, err := inspectAppend(file, info.Size(), change)
		return placed || kept && info.Size() == change.BaseSize, err
	}
	if change.BaseExists {
		sum, err := contentSum(file)
		if err != nil || change.BaseSum == "" || change.BaseSum == sum {
			return err == nil, err
		}
	}
	if change.Kind != txn.KindWrite || info.Size() > txn.MaxBytes {
		return false, nil
	}
	body, err := readAt(file, 0, info.Size())
	if err != nil {
		return false, err
	}
	// No version stores a JSON document that is not valid, so it is damaged. Other
	// files can contain valid JSON by chance, such as one JSON line or a number.
	damaged := strings.HasSuffix(change.Path, ".json") &&
		json.Valid([]byte(change.Data)) && !json.Valid([]byte(body))
	return damaged || isWritten(body, change.Data), nil
}

// inspectAppend reports whether a file still has its original content, and
// whether that is followed by at least the start of the appended data. Newer data
// may follow complete data, but writing the rest of incomplete data would
// overwrite it.
func inspectAppend(file *os.File, size int64, change txn.Change) (kept, placed bool, err error) {
	length := int64(len(change.BaseTail))
	tail, err := readAt(file, change.BaseSize-length, length)
	if err != nil || tail != change.BaseTail || size < change.BaseSize {
		return false, false, err
	}
	added, err := readAt(file, change.BaseSize, min(size-change.BaseSize, int64(len(change.Data))))
	placed = added != "" && (added == change.Data ||
		size <= change.BaseSize+int64(len(change.Data)) && isWritten(added, change.Data))
	return true, placed, err
}

// isWritten reports whether content can be the result of writing data, which may
// have been interrupted. Each byte was then written, or is still zero.
func isWritten(content, data string) bool {
	if len(content) > len(data) {
		return false
	}
	for index := range len(content) {
		if content[index] != data[index] && content[index] != 0 {
			return false
		}
	}
	return true
}
