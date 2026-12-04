package local

import (
	"os"

	"github.com/Laisky/errors/v2"
	"golang.org/x/sys/windows"
)

// tryLock attempts a non-blocking LockFileEx on the first byte. The lock belongs
// to this handle, so it also excludes other handles in the same process.
func tryLock(file *os.File, exclusive bool) (locked bool, err error) {
	flags := uint32(windows.LOCKFILE_FAIL_IMMEDIATELY)
	if exclusive {
		flags |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	err = windows.LockFileEx(windows.Handle(file.Fd()), flags, 0, 1, 0, &windows.Overlapped{})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_IO_PENDING) {
		return false, nil
	}
	return err == nil, errors.Wrap(err, "lock file")
}

// unlock releases the lock explicitly, because Windows may delay the release
// that follows closing a handle.
func unlock(file *os.File) error {
	return errors.Wrap(windows.UnlockFileEx(
		windows.Handle(file.Fd()), 0, 1, 0, &windows.Overlapped{}), "unlock file")
}

// isReadOnly reports an error caused by a write-protected volume.
func isReadOnly(err error) bool { return errors.Is(err, windows.ERROR_WRITE_PROTECT) }

// syncDirectory does nothing: a directory handle opened by package os cannot be
// flushed. File contents are flushed, but renames and removals are not guaranteed
// to survive a power loss on Windows.
func syncDirectory(*os.File) error { return nil }
