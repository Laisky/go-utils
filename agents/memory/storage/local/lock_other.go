//go:build !(darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd || windows)

package local

import (
	stdErrors "errors"
	"os"

	"github.com/Laisky/errors/v2"
)

// tryLock reports that this platform has no lock that excludes both other
// processes and other handles in the same process.
func tryLock(*os.File, bool) (locked bool, err error) {
	return false, errors.Wrap(stdErrors.ErrUnsupported, "memory storage file locking")
}

// unlock has nothing to release.
func unlock(*os.File) error { return nil }

// isReadOnly cannot distinguish read-only filesystems on this platform.
func isReadOnly(error) bool { return false }

// syncDirectory has no portable implementation on this platform.
func syncDirectory(*os.File) error { return nil }
