package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/internal/config"
)

// modeOf returns the permission bits of path.
func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	return info.Mode().Perm()
}

func TestTeeToRuntimeLogIsOwnerOnly(t *testing.T) {
	checkModes := runtime.GOOS != "windows"

	t.Run("new directory and file", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "sess", "nested")
		w, closer := teeToRuntimeLog(nil, dir)
		require.NotNil(t, closer)
		_, err := io.WriteString(w, "line one\n")
		require.NoError(t, err)
		require.NoError(t, closer.Close())

		logPath := filepath.Join(dir, config.RuntimeLogFilename)
		if checkModes {
			assert.Equal(t, os.FileMode(0o700), modeOf(t, dir))
			assert.Equal(t, os.FileMode(0o600), modeOf(t, logPath))
		}
		data, err := os.ReadFile(logPath)
		require.NoError(t, err)
		assert.Equal(t, "line one\n", string(data))
	})

	t.Run("existing loose log is tightened and appended to", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "sess")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		logPath := filepath.Join(dir, config.RuntimeLogFilename)
		require.NoError(t, os.WriteFile(logPath, []byte("old\n"), 0o644))
		// Chmod past the umask so the starting modes are known.
		require.NoError(t, os.Chmod(dir, 0o755))
		require.NoError(t, os.Chmod(logPath, 0o644))

		w, closer := teeToRuntimeLog(nil, dir)
		require.NotNil(t, closer)
		_, err := io.WriteString(w, "new\n")
		require.NoError(t, err)
		require.NoError(t, closer.Close())

		if checkModes {
			assert.Equal(t, os.FileMode(0o600), modeOf(t, logPath))
			assert.Equal(t, os.FileMode(0o755), modeOf(t, dir), "an existing directory keeps its mode")
		}
		data, err := os.ReadFile(logPath)
		require.NoError(t, err)
		assert.Equal(t, "old\nnew\n", string(data))
	})

	t.Run("tee", func(t *testing.T) {
		dir := t.TempDir()
		var buf bytes.Buffer
		w, closer := teeToRuntimeLog(&buf, dir)
		require.NotNil(t, closer)
		_, err := io.WriteString(w, "both\n")
		require.NoError(t, err)
		require.NoError(t, closer.Close())

		assert.Equal(t, "both\n", buf.String())
		data, err := os.ReadFile(filepath.Join(dir, config.RuntimeLogFilename))
		require.NoError(t, err)
		assert.Equal(t, "both\n", string(data))
	})

	t.Run("no session directory", func(t *testing.T) {
		var buf bytes.Buffer
		w, closer := teeToRuntimeLog(&buf, "")
		assert.Same(t, &buf, w)
		assert.Nil(t, closer)
	})
}
