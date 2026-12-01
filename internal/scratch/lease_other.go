//go:build !unix && !windows

package scratch

import "os"

// A platform with neither flock nor a liveness probe keeps collection age-only —
// the behavior every platform had before the lease. The no-ops are written out
// rather than guarded at every call site so sweepDir reads the same everywhere.

func acquireLease(string) (*os.File, error) { return nil, nil }

// leaseHeld always reports "unknown", which sends sweepDir to the pid check;
// pidAlive then reports false, so the age check decides, as it always did.
func leaseHeld(string) (held, known bool) { return false, false }

func pidAlive(int) bool { return false }
