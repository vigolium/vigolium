//go:build unix

package scratch

import (
	"fmt"
	"os"
	"syscall"
)

// currentUID is a seam for tests.
var currentUID = os.Geteuid

// rootTrusted reports whether path is a directory this user may safely
// allocate under: a real directory (not a symlink), owned by the current user,
// that neither group nor others can write to. Anyone else who owns or can
// write the root can replace what a run puts inside it.
func rootTrusted(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("scratch root %s is not a directory", path)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && int(stat.Uid) != currentUID() {
		return fmt.Errorf("scratch root %s is owned by uid %d", path, stat.Uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("scratch root %s is writable by group or others (%o)", path, info.Mode().Perm())
	}
	return nil
}
