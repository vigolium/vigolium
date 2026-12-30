//go:build windows

package network

// OpenFileLimit is unknown here: Windows sockets have no per-process cap.
func OpenFileLimit() (uint64, bool) { return 0, false }
