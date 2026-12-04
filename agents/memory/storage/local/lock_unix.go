//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package local

import (
	"os"
	"syscall"

	"github.com/Laisky/errors/v2"
)

// tryLock attempts a non-blocking flock. The lock belongs to this open file, so
// it also excludes other handles in the same process, and closing the file or
// ending the process releases it.
func tryLock(file *os.File, exclusive bool) (locked bool, err error) {
	operation := syscall.LOCK_SH | syscall.LOCK_NB
	if exclusive {
		operation = syscall.LOCK_EX | syscall.LOCK_NB
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return false, errors.Wrap(err, "access lock file")
	}
	var lockErr error
	if err = raw.Control(func(fd uintptr) { lockErr = syscall.Flock(int(fd), operation) }); err != nil {
		return false, errors.Wrap(err, "access lock file")
	}
	if errors.Is(lockErr, syscall.EWOULDBLOCK) || errors.Is(lockErr, syscall.EINTR) {
		return false, nil
	}
	return lockErr == nil, errors.Wrap(lockErr, "lock file; the filesystem must support flock")
}

// unlock is unnecessary here because closing the file releases the lock.
func unlock(*os.File) error { return nil }

// isReadOnly reports an error caused by a read-only filesystem.
func isReadOnly(err error) bool { return errors.Is(err, syscall.EROFS) }

// syncDirectory flushes directory entries. A filesystem that cannot flush
// directories reports EINVAL or ENOTSUP and offers no stronger operation.
func syncDirectory(directory *os.File) error {
	err := directory.Sync()
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) {
		return nil
	}
	return errors.Wrap(err, "sync directory")
}
