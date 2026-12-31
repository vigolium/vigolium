package recon

import (
	"strings"
	"testing"
)

func TestIsRandomNotFoundDirPath(t *testing.T) {
	for _, p := range randomNotFoundPaths() {
		if nested := strings.Count(p, "/") > 1; IsRandomNotFoundDirPath(p) != nested {
			t.Errorf("IsRandomNotFoundDirPath(%q) = %v, want %v", p, !nested, nested)
		}
	}
	for _, p := range []string{"/", "/api/v1", "/f113a74dbe53/", "/f113a74dbe53/217abad2/x", "/F113A74DBE53/217ABAD2"} {
		if IsRandomNotFoundDirPath(p) {
			t.Errorf("IsRandomNotFoundDirPath(%q) = true", p)
		}
	}
}
