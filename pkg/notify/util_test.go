package notify

import (
	"strings"
	"testing"
)

func TestSanitizeFilename(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"plain", "plain"},
		{"a/b", "a_b"},
		{"a\\b", "a_b"},
		{"host:8080", "host_8080"},
		{`a*b?c"d<e>f|g`, "a_b_c_d_e_f_g"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := SanitizeFilename(tt.in); got != tt.want {
				t.Errorf("SanitizeFilename(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestGenerateFilename(t *testing.T) {
	got := GenerateFilename("sql/injection", "host:8080", "txt")
	// moduleID and host must be sanitized; extension preserved.
	if strings.ContainsAny(got, "/:") {
		t.Errorf("GenerateFilename did not sanitize separators: %q", got)
	}
	if !strings.HasPrefix(got, "sql_injection_host_8080_") {
		t.Errorf("unexpected prefix: %q", got)
	}
	if !strings.HasSuffix(got, ".txt") {
		t.Errorf("missing extension: %q", got)
	}
}
