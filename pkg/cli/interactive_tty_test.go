package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
)

// Commands that need a terminal refuse a headless run as a usage error that
// names the non-interactive form, instead of the TUI library's raw error;
// an empty --stdin prompt is refused before anything is sent.
func TestInteractiveCommandsWithoutTerminal(t *testing.T) {
	st := seedC6Store(t)
	src := t.TempDir()
	for _, c := range []struct {
		args []string
		hint string
	}{
		{[]string{"olium"}, "-p"},
		{[]string{"agent", "triage"}, "agent triage <finding-id>"},
		{[]string{"audit", "--source", src, "-i", "--driver", "audit"}, "without -i"},
		{[]string{"agent", "query", "--stdin"}, "stdin was empty"},
		{[]string{"olium", "-p", "-"}, "non-empty prompt"},
	} {
		code, out, errOut := st.run(t, c.args...)
		if code != 2 || !strings.Contains(out+errOut, c.hint) {
			t.Errorf("%v: exit %d, want 2 naming %q\n%s\n%s", c.args, code, c.hint, out, errOut)
		}
		if strings.Contains(out+errOut, "/dev/tty") {
			t.Errorf("%v: raw TTY error leaked:\n%s", c.args, out+errOut)
		}
	}
}

// TestReadNonEmptyStdin: the --stdin prompt goes through the bounded reader,
// so an inherited pipe that never closes ends at --input-read-timeout.
func TestReadNonEmptyStdin(t *testing.T) {
	t.Run("text", func(t *testing.T) {
		w := withPipedStdin(t)
		if _, err := w.WriteString("  find the admin panel\n"); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		got, err := readNonEmptyStdin("--stdin")
		if err != nil || got != "find the admin panel" {
			t.Fatalf("got %q, %v; want %q, nil", got, err, "find the admin panel")
		}
	})
	t.Run("empty", func(t *testing.T) {
		w := withPipedStdin(t)
		_ = w.Close()
		_, err := readNonEmptyStdin("--stdin")
		if classifyExitCode(err) != ExitUsageError {
			t.Fatalf("err = %v, want a usage error", err)
		}
	})
	t.Run("never closes", func(t *testing.T) {
		old := globalInputReadTimeout
		globalInputReadTimeout = 50 * time.Millisecond
		t.Cleanup(func() { globalInputReadTimeout = old })
		_ = withPipedStdin(t) // write nothing, never close

		done := make(chan error, 1)
		go func() {
			_, err := readNonEmptyStdin("--stdin")
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !errors.Is(err, clicommon.ErrStdinTimeout) {
				t.Fatalf("err = %v, want one wrapping ErrStdinTimeout", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("readNonEmptyStdin did not return: stdin read is unbounded")
		}
	})
}

func TestTTYDevice(t *testing.T) {
	for goos, want := range map[string]string{
		"windows": "CONIN$",
		"linux":   "/dev/tty",
		"darwin":  "/dev/tty",
		"freebsd": "/dev/tty",
	} {
		if got := ttyDevice(goos); got != want {
			t.Errorf("ttyDevice(%q) = %q, want %q", goos, got, want)
		}
	}
}
