package configcmd

import (
	"os"
	"testing"

	"github.com/vigolium/vigolium/internal/paths"
)

// TestMain drops a VIGOLIUM_STATE_DIR inherited from the developer's shell:
// tests point HOME at a temp dir and expect vigolium's state under it, and the
// override would move it elsewhere. Tests of the override set it with
// t.Setenv.
func TestMain(m *testing.M) {
	_ = os.Unsetenv(paths.StateDirEnv)
	os.Exit(m.Run())
}
