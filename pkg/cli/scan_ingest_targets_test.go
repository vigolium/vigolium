package cli

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `scan <url> -i spec.json` takes the positional URL the way `-t <url>` is
// taken: as the spec's base URL. It used to be dropped on the -i path, so the
// spec's own server was used and the named target was never sent anything.
func TestScanWithInputUsesPositionalTarget(t *testing.T) {
	if testing.Short() {
		t.Skip("re-execs the CLI")
	}
	srv, hits := methodCountingServer(t)
	home := a3Home(t, "127.0.0.1")
	dbPath := filepath.Join(t.TempDir(), "store.sqlite")
	// The spec names another server; the positional URL overrides it.
	spec := writeItemsSpec(t, "http://spec.invalid")

	code, stdout, stderr := runA3(t, home, "scan", srv.URL+"/", "-i", spec, "-I", "openapi", "--db", dbPath,
		"--only", "dynamic-assessment", "--passive-only")
	require.Equal(t, 0, code, "scan\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
	got := hits()
	assert.Positive(t, got["GET /items"], "the spec's GET operation is sent to the positional target: %v", got)
}
