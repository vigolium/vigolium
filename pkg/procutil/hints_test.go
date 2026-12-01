package procutil

import "testing"

func TestHintCommands(t *testing.T) {
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"interrupt linux", InterruptCommand("linux", 42), "kill -INT 42"},
		{"interrupt darwin", InterruptCommand("darwin", 42), "kill -INT 42"},
		{"interrupt windows", InterruptCommand("windows", 42), "taskkill /PID 42 /F"},
		{"inspect linux", InspectCommand("linux", 42), "ps -p 42"},
		{"inspect darwin", InspectCommand("darwin", 42), "ps -p 42"},
		{"inspect windows", InspectCommand("windows", 42), `tasklist /FI "PID eq 42"`},
		{"terminate linux", TerminateCommand("linux", 42), "kill -TERM 42"},
		{"terminate darwin", TerminateCommand("darwin", 42), "kill -TERM 42"},
		{"terminate windows", TerminateCommand("windows", 42), "taskkill /PID 42 /F"},
		{"elevation linux", ElevationAdvice("linux"), "re-run with sudo"},
		{"elevation darwin", ElevationAdvice("darwin"), "re-run with sudo"},
		{"elevation windows", ElevationAdvice("windows"), "re-run from an elevated prompt (Run as administrator)"},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, tt.got, tt.want)
		}
	}
}
