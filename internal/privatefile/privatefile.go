// Package privatefile creates files and directories that only their owner can
// read. Agent sessions hold target credentials, login bodies and full
// transcripts; every writer of such an artifact goes through this package so
// the modes cannot drift apart between sibling writers.
//
// A directory that already exists keeps its mode: with --session-dir it may be
// a directory the operator uses for other things. A file is always tightened,
// because the name is ours.
package privatefile

import "os"

const (
	// DirMode is the mode of a directory created here.
	DirMode os.FileMode = 0o700
	// FileMode is the mode of a file created or rewritten here.
	FileMode os.FileMode = 0o600
)

// MkdirAll creates dir and any missing parents owner-only.
func MkdirAll(dir string) error { return os.MkdirAll(dir, DirMode) }

// WriteFile writes data to path owner-only. A file that already exists with a
// looser mode is tightened: os.WriteFile applies its mode only on creation.
func WriteFile(path string, data []byte) error {
	if err := os.WriteFile(path, data, FileMode); err != nil {
		return err
	}
	return os.Chmod(path, FileMode)
}

// OpenAppend opens path for appending, creating it owner-only and tightening
// it when it already exists.
func OpenAppend(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, FileMode)
	if err != nil {
		return nil, err
	}
	// Best effort: a filesystem without POSIX modes still gets the file.
	_ = f.Chmod(FileMode)
	return f, nil
}
