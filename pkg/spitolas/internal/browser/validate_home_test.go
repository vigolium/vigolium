package browser

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestValidateBrowserBinWritesNothingToHome runs the probe against a script with
// the side effect of Google's Linux launcher, which creates its data directory
// under HOME unless XDG_DATA_HOME says otherwise. `scan -S` probes the installed
// browsers and promises to leave HOME alone.
func TestValidateBrowserBinWritesNothingToHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell script")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_DATA_HOME", "")

	bin := filepath.Join(t.TempDir(), "google-chrome")
	script := `#!/bin/sh
d="${XDG_DATA_HOME:-$HOME/.local/share/applications}"
mkdir -p "$d" && touch "$d/mimeapps.list" || exit 1
echo "Google Chrome 142.0.0.0"
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	if !validateBrowserBin(bin) {
		t.Fatal("a working browser was rejected")
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("the version probe created %s under HOME", e.Name())
	}
}
