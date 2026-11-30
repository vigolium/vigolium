package agent

import (
	"os"
	"path/filepath"
	"testing"

	auditbin "github.com/vigolium/vigolium/pkg/audit/bin"
)

// TestMain points the vigolium-audit resolver at a stub executable for the
// whole package, so no test downloads (default builds) or extracts
// (audit_embed builds) the real helper.
func TestMain(m *testing.M) {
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
