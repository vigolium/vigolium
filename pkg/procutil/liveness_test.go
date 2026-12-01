package procutil

import "testing"

func TestOpenErrMeansAlive(t *testing.T) {
	tests := []struct {
		name  string
		errno uintptr
		want  bool
	}{
		{"access denied: exists, not ours", 5, true},
		{"invalid parameter: no such pid", 87, false},
		{"no error code", 0, false},
		{"invalid handle", 6, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := openErrMeansAlive(tt.errno); got != tt.want {
				t.Errorf("openErrMeansAlive(%d) = %v, want %v", tt.errno, got, tt.want)
			}
		})
	}
}
