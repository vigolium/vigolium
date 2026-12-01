//go:build windows

package scratch

import (
	"os"

	"github.com/vigolium/vigolium/pkg/procutil"
)

// Windows has no flock, so there is no lease here: acquireLease takes nothing
// and leaseHeld answers "unknown", which sends ownerIsAlive to the owner's pid.

func acquireLease(string) (*os.File, error) { return nil, nil }

func leaseHeld(string) (held, known bool) { return false, false }

// pidAlive reports whether pid names a running process. Without it the sweep
// was age-only on Windows, and a long scan's directory — whose mtime stops
// advancing once its subdirectories exist — was removed under the running
// scan. A process this user may not query counts as alive, for the reason
// lease_unix.go gives for EPERM.
func pidAlive(pid int) bool { return procutil.IsProcessAlive(pid) }
