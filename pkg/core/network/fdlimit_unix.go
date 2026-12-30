//go:build !windows

package network

import "syscall"

// OpenFileLimit is the process's soft open-file limit (false when unknown).
// Every connection holds one descriptor, so it bounds how many may be open.
func OpenFileLimit() (uint64, bool) {
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err != nil {
		return 0, false
	}
	return uint64(rl.Cur), true //nolint:unconvert // platform field widths differ
}
