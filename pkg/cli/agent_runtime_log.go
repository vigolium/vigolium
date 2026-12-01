package cli

import (
	"io"
	"path/filepath"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/internal/privatefile"
)

// teeToRuntimeLog returns a writer that mirrors w to
// {sessionDir}/runtime.log, so that `vigolium log <uuid>` and
// `vigolium log ls` can tail/show the session's output later. If the file
// can't be opened (or sessionDir is empty), w is returned unchanged and
// the returned closer is nil. The caller must defer-close any non-nil
// closer so the file flushes on exit. The log carries the full agent stream
// (tool calls, requests with their auth headers), so it and a session
// directory created here are owner-only.
func teeToRuntimeLog(w io.Writer, sessionDir string) (io.Writer, io.Closer) {
	if sessionDir == "" {
		return w, nil
	}
	if err := privatefile.MkdirAll(sessionDir); err != nil {
		return w, nil
	}
	logPath := filepath.Join(sessionDir, config.RuntimeLogFilename)
	f, err := privatefile.OpenAppend(logPath)
	if err != nil {
		return w, nil
	}
	if w == nil {
		return f, f
	}
	return io.MultiWriter(w, f), f
}
