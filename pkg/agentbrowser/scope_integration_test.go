//go:build !windows

package agentbrowser

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/procutil"
)

// TestRealDaemonClosedAtEnd drives the installed agent-browser the way the
// model's bash does - no flags, the run's env only - and checks the detached
// daemon it starts is gone after end.
func TestRealDaemonClosedAtEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("launches a real browser")
	}
	bin, err := exec.LookPath("agent-browser")
	if err != nil {
		t.Skip("agent-browser not installed")
	}
	t.Setenv(EnvSocketDir, "")

	ctx, end := Begin(context.Background(), "")
	dir := socketDir(ctx)
	t.Cleanup(func() {
		// Never leak a browser from the test itself.
		c := exec.Command(bin, "close", "--all")
		c.Env = procutil.CommandEnv(ctx, nil)
		_ = c.Run()
		_ = os.RemoveAll(dir)
	})

	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	open := exec.CommandContext(cctx, bin, "--session-name", "vigolium-autopilot-test", "open", "about:blank")
	open.Env = procutil.CommandEnv(ctx, nil)
	if out, err := open.CombinedOutput(); err != nil {
		t.Skipf("agent-browser could not open a browser here: %v: %s", err, out)
	}
	raw, err := os.ReadFile(dir + "/default.pid")
	if err != nil {
		t.Fatalf("daemon did not start inside the run's socket dir: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("pid file %q: %v", raw, err)
	}

	end()

	deadline := time.Now().Add(10 * time.Second)
	for procutil.IsProcessAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("daemon %d still running after end", pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("socket dir left behind (err=%v)", err)
	}
}
