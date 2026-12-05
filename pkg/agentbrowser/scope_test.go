package agentbrowser

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/procutil"
)

func envValue(entries []string, name string) (string, bool) {
	for _, e := range entries {
		if k, v, ok := strings.Cut(e, "="); ok && k == name {
			return v, true
		}
	}
	return "", false
}

func TestBeginScopesSocketDirAndIdleTimeout(t *testing.T) {
	t.Setenv(EnvSocketDir, "")
	t.Setenv(EnvIdleTimeout, "")

	ctx, end := Begin(context.Background(), "")
	dir := socketDir(ctx)
	if dir == "" {
		t.Fatal("Begin did not record a socket dir")
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Fatalf("socket dir %q not created: %v", dir, err)
	}
	// Room for a model-chosen session name plus ".sock" under the ~104-byte
	// Unix socket path limit.
	if runtime.GOOS != "windows" && len(dir) > maxSocketBase+16 {
		t.Errorf("socket dir %q is %d bytes; sockets under it may exceed the path limit", dir, len(dir))
	}
	env := procutil.ContextEnv(ctx)
	if got, _ := envValue(env, EnvSocketDir); got != dir {
		t.Errorf("%s = %q, want %q", EnvSocketDir, got, dir)
	}
	if got, _ := envValue(env, EnvIdleTimeout); got != "1800000" {
		t.Errorf("%s = %q, want the 30m default", EnvIdleTimeout, got)
	}

	// A nested run shares the outer scope and must not close it.
	inner, innerEnd := Begin(ctx, "")
	if socketDir(inner) != dir {
		t.Errorf("nested Begin opened %q, want the outer %q", socketDir(inner), dir)
	}
	innerEnd()
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("nested end removed the outer scope: %v", err)
	}

	end()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("end left the unused socket dir behind (err=%v)", err)
	}
	end() // idempotent
}

func TestBeginKeepsOperatorIdleTimeout(t *testing.T) {
	t.Setenv(EnvSocketDir, "")
	t.Setenv(EnvIdleTimeout, "60000")

	ctx, end := Begin(context.Background(), "")
	defer end()
	if _, set := envValue(procutil.ContextEnv(ctx), EnvIdleTimeout); set {
		t.Errorf("Begin overrode the operator's %s", EnvIdleTimeout)
	}
}

func TestBeginLeavesOperatorSocketDirAlone(t *testing.T) {
	pinned := t.TempDir()
	t.Setenv(EnvSocketDir, pinned)

	ctx, end := Begin(context.Background(), "")
	if env := procutil.ContextEnv(ctx); len(env) != 0 {
		t.Errorf("Begin set %v despite an operator-pinned socket dir", env)
	}
	if socketDir(ctx) != "" {
		t.Errorf("socketDir = %q, want empty for a pinned socket dir", socketDir(ctx))
	}
	// A nested run must not open its own scope under the pinned one either.
	inner, innerEnd := Begin(ctx, "")
	if len(procutil.ContextEnv(inner)) != 0 {
		t.Error("nested Begin scoped a run whose operator pinned the socket dir")
	}
	innerEnd()
	end()
	if _, err := os.Stat(pinned); err != nil {
		t.Errorf("end touched the operator's socket dir: %v", err)
	}
}

// fakeAgentBrowser writes a stand-in agent-browser that records its argv and
// socket dir, and removes the pid files as `close --all` does when ok.
func fakeAgentBrowser(t *testing.T, ok bool) (bin, logFile string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in for agent-browser")
	}
	tmp := t.TempDir()
	logFile = filepath.Join(tmp, "calls.log")
	body := `echo "$* dir=$AGENT_BROWSER_SOCKET_DIR" >> "` + logFile + `"` + "\n"
	if ok {
		body += `rm -f "$AGENT_BROWSER_SOCKET_DIR"/*.pid "$AGENT_BROWSER_SOCKET_DIR"/*.sock` + "\n"
	} else {
		body += "echo boom >&2\nexit 3\n"
	}
	bin = filepath.Join(tmp, "agent-browser")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, logFile
}

func TestEndClosesDaemonsInScopeOnly(t *testing.T) {
	t.Setenv(EnvSocketDir, "")
	bin, logFile := fakeAgentBrowser(t, true)

	ctx, end := Begin(context.Background(), bin)
	dir := socketDir(ctx)
	if err := os.WriteFile(filepath.Join(dir, "default.pid"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	end()

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("close was not run: %v", err)
	}
	if got, want := strings.TrimSpace(string(raw)), "close --all dir="+dir; got != want {
		t.Errorf("agent-browser called as %q, want %q", got, want)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("socket dir not removed after a clean close (err=%v)", err)
	}
}

func TestEndSkipsCloseWhenNoBrowserRan(t *testing.T) {
	t.Setenv(EnvSocketDir, "")
	bin, logFile := fakeAgentBrowser(t, true)

	_, end := Begin(context.Background(), bin)
	end()
	if _, err := os.Stat(logFile); !os.IsNotExist(err) {
		t.Error("end spawned agent-browser for a run that never started a daemon")
	}
}

func TestEndKeepsDirWhenCloseFails(t *testing.T) {
	t.Setenv(EnvSocketDir, "")
	bin, _ := fakeAgentBrowser(t, false)

	ctx, end := Begin(context.Background(), bin)
	dir := socketDir(ctx)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.WriteFile(filepath.Join(dir, "default.pid"), []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	end()
	if _, err := os.Stat(filepath.Join(dir, "default.pid")); err != nil {
		t.Errorf("a failed close should leave the dir for manual cleanup: %v", err)
	}
}
