//go:build windows

package diagnostics

func freeBytes(string) (uint64, bool) { return 0, false }

// OpenFileLimit is unknown: Windows sockets have no per-process cap.
func OpenFileLimit() (uint64, bool) { return 0, false }
