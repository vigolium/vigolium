// Package testutil provides common test utilities for spitolas tests.
package testutil

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// getProjectRoot returns the repository root directory.
func getProjectRoot() string {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		panic("failed to get caller info")
	}
	// testutil.go is at pkg/spitolas/internal/testutil/testutil.go
	// Go up 4 levels: testutil -> internal -> spitolas -> pkg -> repo root
	return filepath.Join(filepath.Dir(filename), "..", "..", "..", "..")
}

// LoadTestHTML loads an HTML file from testdata/html/ directory.
func LoadTestHTML(t testing.TB, filename string) string {
	t.Helper()
	path := filepath.Join(getProjectRoot(), "test", "spitolas", "testdata", "html", filename)
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to load test HTML %s: %v", filename, err)
	}
	return string(content)
}

// ResetCounters is a placeholder - tests should call package-specific reset functions directly.
// For state tests: state.ResetCounter()
// For action tests: action.ResetCounter()
// This avoids import cycles in the testutil package.
