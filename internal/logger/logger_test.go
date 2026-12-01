package logger

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// repeats is how many identical lines each sampling test writes. The sampler
// keeps the first 5 of a message per second and then every 100th, so 50 is
// well past the point where an unsampled and a sampled stream differ.
const repeats = 50

// newTestLogger builds a logger from cfg whose console is an in-memory buffer.
func newTestLogger(t *testing.T, cfg Config) (*zap.Logger, *bytes.Buffer) {
	t.Helper()
	console := &bytes.Buffer{}
	core, ok := buildCore(cfg, zapcore.AddSync(console))
	require.True(t, ok, "buildCore must produce a core for %+v", cfg)
	return zap.New(core), console
}

func lineCount(s string) int { return strings.Count(s, "\n") }

func readLogFile(t *testing.T, l *zap.Logger, path string) string {
	t.Helper()
	_ = l.Sync()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(b)
}

// TestErrorLinesAreNeverSampled: a burst of identical Error lines reaches the
// console whole, even at a level where Debug/Info are sampled.
func TestErrorLinesAreNeverSampled(t *testing.T) {
	l, console := newTestLogger(t, Config{Level: DebugLevel})
	for i := 0; i < repeats; i++ {
		l.Error("same")
	}
	require.Equal(t, repeats, lineCount(console.String()))
}

// TestInfoLinesAreSampledOnConsole: high-volume Info lines are still thinned on
// the console.
func TestInfoLinesAreSampledOnConsole(t *testing.T) {
	l, console := newTestLogger(t, Config{Level: DebugLevel})
	for i := 0; i < repeats; i++ {
		l.Info("same")
	}
	got := lineCount(console.String())
	require.Less(t, got, repeats, "identical Info lines are sampled on the console")
	require.GreaterOrEqual(t, got, 5, "the first 5 of a message always get through")
}

// TestLogFileIsNeverSampled: the log file receives every line, including the
// ones the console sampler drops.
func TestLogFileIsNeverSampled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.log")
	l, console := newTestLogger(t, Config{Level: DebugLevel, LogFile: path})
	for i := 0; i < repeats; i++ {
		l.Info("same")
	}
	require.Equal(t, repeats, lineCount(readLogFile(t, l, path)))
	require.Less(t, lineCount(console.String()), repeats, "the console beside it is still sampled")
}

// TestSilentStillWritesLogFile: Silent turns the console off, not the file.
func TestSilentStillWritesLogFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.log")
	l, console := newTestLogger(t, Config{Level: InfoLevel, Silent: true, LogFile: path})
	l.Info("kept")
	require.Empty(t, console.String(), "a silenced console receives nothing")
	require.Contains(t, readLogFile(t, l, path), "kept")
}

// TestSilentWithoutFileIsNop: with the console silenced and no file there is
// nothing to log to, and Init falls back to a no-op logger.
func TestSilentWithoutFileIsNop(t *testing.T) {
	console := &bytes.Buffer{}
	core, ok := buildCore(Config{Silent: true}, zapcore.AddSync(console))
	require.False(t, ok)
	require.Nil(t, core)

	// Init replaces the zap globals; put them back for the rest of the package.
	prev := zap.L()
	t.Cleanup(func() { zap.ReplaceGlobals(prev) })

	var l *zap.Logger
	require.NotPanics(t, func() { l = Init(Config{Level: SilentLevel}) })
	require.NotNil(t, l)
	require.NotPanics(t, func() { l.Error("dropped") })
}

// TestErrorLevelDropsInfo: the level still filters the console.
func TestErrorLevelDropsInfo(t *testing.T) {
	l, console := newTestLogger(t, Config{Level: ErrorLevel})
	l.Info("info-line-dropped")
	l.Error("error-line-kept")
	out := console.String()
	require.Contains(t, out, "error-line-kept")
	require.NotContains(t, out, "info-line-dropped")
}
