//go:build windows

package queue

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"

	"github.com/vigolium/vigolium/pkg/procutil"
)

// tryLockFile opens path (0600) and takes an exclusive, non-blocking lock on
// its first byte. Like flock on the unixes, the lock belongs to the open handle:
// it is released when the file is closed or the process dies.
func tryLockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	err = windows.LockFileEx(windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, new(windows.Overlapped))
	if err != nil {
		_ = f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_IO_PENDING) {
			return nil, errDirLocked
		}
		return nil, err
	}
	return f, nil
}

func unlockFile(f *os.File) {
	_ = windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, new(windows.Overlapped))
	_ = f.Close()
}

// pidKnownDead reports whether pid definitely names no running process
// (procutil counts one that exists under another account as alive).
func pidKnownDead(pid int) bool {
	return pid > 0 && !procutil.IsProcessAlive(pid)
}
