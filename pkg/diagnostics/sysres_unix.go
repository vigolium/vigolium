//go:build !windows

package diagnostics

import "syscall"

// freeBytes is the space available to an unprivileged user under dir.
func freeBytes(dir string) (uint64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return uint64(st.Bavail) * uint64(st.Bsize), true //nolint:gosec,unconvert // platform field widths differ
}
