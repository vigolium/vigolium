package cli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/require"
)

func TestWriteDownloadedFile_ReplacesOnSuccess(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "r.tar.gz")
	require.NoError(t, os.WriteFile(dst, []byte("old"), 0o644))

	require.NoError(t, writeDownloadedFile(dst, strings.NewReader("new bytes")))

	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	require.Equal(t, "new bytes", string(got))
}

// A download that fails part-way must not replace a good copy with a
// truncated one.
func TestWriteDownloadedFile_KeepsTheOldFileOnFailure(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "r.tar.gz")
	require.NoError(t, os.WriteFile(dst, []byte("old"), 0o644))

	r := io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(errors.New("connection reset")))
	require.Error(t, writeDownloadedFile(dst, r))

	got, err := os.ReadFile(dst)
	require.NoError(t, err)
	require.Equal(t, "old", string(got))

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "no staging file may be left behind")
}

func TestWriteDownloadedFile_NewFile(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "r.tar.gz")

	r := io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(errors.New("connection reset")))
	require.Error(t, writeDownloadedFile(dst, r))

	_, err := os.Stat(dst)
	require.ErrorIs(t, err, os.ErrNotExist)
}
