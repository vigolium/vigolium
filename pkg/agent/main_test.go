package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vigolium/vigolium/internal/paths"
	auditbin "github.com/vigolium/vigolium/pkg/audit/bin"
)

// TestMain points the vigolium-audit resolver at a stub executable for the
// whole package, so no test downloads (default builds) or extracts
// (audit_embed builds) the real helper. It also drops a VIGOLIUM_STATE_DIR
// inherited from the developer's shell: tests point HOME at a temp dir and
// expect vigolium's state under it, and the override would move it elsewhere.
func TestMain(m *testing.M) {
	_ = os.Unsetenv(paths.StateDirEnv)
	dir, err := os.MkdirTemp("", "vigolium-audit-stub")
	if err != nil {
		panic(err)
	}
	stub := filepath.Join(dir, "vigolium-audit")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\n"), 0o755); err != nil {
		panic(err)
	}
	_ = os.Setenv(auditbin.BinaryEnv, stub)
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
