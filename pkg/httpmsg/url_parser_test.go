package httpmsg

import (
	"testing"
)

// TestGetDefaultPort tests default port lookup
func TestGetDefaultPort(t *testing.T) {
	tests := []struct {
		protocol string
		want     int
	}{
		{"http", 80},
		{"HTTP", 80}, // Case insensitive
		{"https", 443},
		{"HTTPS", 443},
		{"ws", 80},
		{"wss", 443},
		{"ftp", -1}, // Unknown
		{"", -1},    // Empty
	}

	for _, tt := range tests {
		got := GetDefaultPort(tt.protocol)
		if got != tt.want {
			t.Errorf("GetDefaultPort(%q) = %d, want %d", tt.protocol, got, tt.want)
		}
	}
}

// TestToLowerString tests string lowercase conversion
func TestToLowerString(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"HTTP", "http"},
		{"HTTPS", "https"},
		{"Example.COM", "example.com"},
		{"already-lower", "already-lower"},
		{"MiXeD-CaSe", "mixed-case"},
		{"", ""},
	}

	for _, tt := range tests {
		got := ToLowerString(tt.input)
		if got != tt.want {
			t.Errorf("ToLowerString(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}
