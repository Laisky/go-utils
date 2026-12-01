package local

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"

	"github.com/Laisky/errors/v2"

	"github.com/Laisky/go-utils/v6/agents/memory/internal/txn"
)

// contentSum identifies the complete content of a file.
func contentSum(file io.Reader) (string, error) {
	sum := sha256.New()
	_, err := io.Copy(sum, file)
	return hex.EncodeToString(sum.Sum(nil)), errors.Wrap(err, "identify file")
}

// isOutdated reports whether another program has changed a file of a pending
// transaction. Only a program without transactions can do that, such as an older
// version during an upgrade. Applying the transaction could then overwrite newer
// data or restore deleted data. Optional changes are ignored, because their files
// hold only telemetry.
func (engine *Engine) isOutdated(project string, changes []txn.Change) (bool, error) {
	root, err := engine.openProjectRoot(project, false)
	if errors.Is(err, errProjectRootNotFound) || err == nil && root == nil {
		return true, nil // The whole project was deleted.
	}
	if err != nil {
		return false, errors.Wrap(err, "open project root")
	}
	defer func() { _ = root.Close() }()
	for _, change := range changes {
		if change.Optional {
			continue
		}
		expected, err := isExpected(root, change)
		if err != nil || !expected {
			return err == nil, err
		}
	}
	return false, nil
}

// isExpected reports whether a file shows its original content, the applied
// change or an interrupted attempt to apply it. Newer data may follow an append.
func isExpected(root *os.Root, change txn.Change) (bool, error) {
	file, err := root.Open(relative(change.Path))
	if errors.Is(err, fs.ErrNotExist) {
		return change.Kind == txn.KindDelete || !change.BaseExists, nil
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
	// No version stores a JSON document that is not valid, so it is damaged.
	damaged := json.Valid([]byte(change.Data)) && !json.Valid([]byte(body))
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
