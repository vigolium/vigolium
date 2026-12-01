package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vigolium/vigolium/internal/scratch"
)

func TestKitTmpCleanValidate(t *testing.T) {
	for _, tc := range []struct {
		maxAge time.Duration
		goos   string
		usage  bool
	}{
		{-time.Second, "linux", true},
		{0, "windows", true},
		{0, "linux", false},
		{0, "darwin", false},
		{time.Hour, "windows", false},
	} {
		err := tmpCleanValidate(tc.maxAge, tc.goos)
		if tc.usage {
			require.Error(t, err, "%s on %s", tc.maxAge, tc.goos)
			assert.Equal(t, ExitUsageError, classifyExitCode(err), "%s on %s", tc.maxAge, tc.goos)
		} else {
			assert.NoError(t, err, "%s on %s", tc.maxAge, tc.goos)
		}
	}
}

// `--max-age 0` used to reach the sweep as "use the default", so a young
// abandoned directory survived; and --dry-run must list it without taking it.
func TestKitTmpCleanDryRunRemovesNothing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the temp directory is not taken from TMPDIR on windows")
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	require.NoError(t, os.Mkdir(scratch.Root(), 0o700))
	// A pid that cannot exist, so the owner is dead; the directory is brand new.
	abandoned := filepath.Join(scratch.Root(), "p999999999-0c0c0c0c")
	require.NoError(t, os.Mkdir(abandoned, 0o700))

	result, err := tmpCleanRun(0, true)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Total)
	assert.Equal(t, []string{abandoned}, result.Candidates)
	assert.False(t, result.CandidatesTruncated)
	assert.DirExists(t, abandoned)

	result, err = tmpCleanRun(0, false)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Total)
	assert.Empty(t, result.Candidates)
	assert.NoDirExists(t, abandoned)
}
