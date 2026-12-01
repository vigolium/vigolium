//go:build unix

package scratch

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// acquireForTest takes one holder and returns the process directory along with
// the Release that pairs with it. The holder is also dropped when the test
// ends, unless the test already did, so a failed assertion cannot leak a
// holder into the tests that follow.
func acquireForTest(t *testing.T) (dir string, release func() bool) {
	t.Helper()
	acquireErr := Acquire()
	released := false
	release = func() bool {
		if released {
			return false
		}
		released = true
		return Release()
	}
	t.Cleanup(func() { release() })
	require.NoError(t, acquireErr)

	dir, err := processDir()
	require.NoError(t, err)
	require.NotEmpty(t, dir)
	return dir, release
}

// underPrivateRoot reports whether dir was allocated under a root made for this
// process alone rather than under the shared one.
func underPrivateRoot(dir string) bool {
	return strings.HasPrefix(filepath.Base(filepath.Dir(dir)), rootName+"-private-")
}

// The shared root is the normal case and must stay it: one this process
// creates, and one an earlier run of the same user left behind.
func TestTrustedRootIsUsed(t *testing.T) {
	cases := []struct {
		name       string
		preCreated bool
	}{
		{name: "created on first use"},
		{name: "already there and private", preCreated: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			if tc.preCreated {
				require.NoError(t, os.Mkdir(Root(), 0o700))
			}

			dir, _ := acquireForTest(t)

			assert.Equal(t, Root(), filepath.Dir(dir))
			info, err := os.Lstat(Root())
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
		})
	}
}

// MkdirAll accepts a directory that already exists, so a root anyone can write
// to used to be adopted as it stood.
func TestWritableRootIsNotAdopted(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	require.NoError(t, os.Mkdir(Root(), 0o700))
	require.NoError(t, os.Chmod(Root(), 0o777))

	dir, release := acquireForTest(t)

	require.True(t, underPrivateRoot(dir), "allocated under %s", filepath.Dir(dir))
	private := filepath.Dir(dir)
	info, err := os.Lstat(private)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	assert.True(t, release())
	assert.NoDirExists(t, private, "no sweep collects a private root, so Release has to")
	entries, err := os.ReadDir(Root())
	require.NoError(t, err, "the shared root is not this process's to remove")
	assert.Empty(t, entries, "nothing may be put under a root that is not trusted")
}

// The link's target here is a directory this user owns with a safe mode, so
// only refusing the link itself keeps the run out of it.
func TestSymlinkedRootIsNotAdopted(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	target := t.TempDir()
	require.NoError(t, os.Symlink(target, Root()))

	dir, _ := acquireForTest(t)

	assert.True(t, underPrivateRoot(dir), "allocated under %s", filepath.Dir(dir))
	entries, err := os.ReadDir(target)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be written through a symlinked root")
}

// A root another user created first, even a private one, is theirs: they own
// the parent of everything put inside it.
func TestForeignOwnedRootIsNotAdopted(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	require.NoError(t, os.Mkdir(Root(), 0o700))

	saved := currentUID
	currentUID = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { currentUID = saved })

	dir, _ := acquireForTest(t)

	assert.True(t, underPrivateRoot(dir), "allocated under %s", filepath.Dir(dir))
}

// Sweeping removes whole trees by name and age. Under a root someone else can
// write to, those names are not evidence the trees are this user's scratch.
func TestSweepSkipsAnUntrustedRoot(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	require.NoError(t, os.Mkdir(Root(), 0o700))
	// A pid that has provably exited, so only the root's mode and the
	// directory's age decide what the sweep does with it.
	stale := mkdirAged(t, Root(), "p"+strconv.Itoa(deadPID(t))+"-deadbeef", 2*DefaultMaxAge)
	require.NoError(t, os.Chmod(Root(), 0o777))

	removed, err := SweepRoot(time.Hour)
	require.NoError(t, err)
	assert.Zero(t, removed)
	assert.DirExists(t, stale, "an untrusted root must be left exactly as it is")

	// Trusted again, the same directory is collected, which is the half that
	// proves the skip above came from the root's mode.
	require.NoError(t, os.Chmod(Root(), 0o700))
	removed, err = SweepRoot(time.Hour)
	require.NoError(t, err)
	assert.Equal(t, 1, removed)
	assert.NoDirExists(t, stale)
}
