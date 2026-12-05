// Package agentbrowser bounds the lifetime of the agent-browser daemons an
// agent run starts.
//
// agent-browser runs each browser behind a daemon that detaches from the CLI
// that spawned it (it is reparented to init and leads its own process group),
// and in the releases we support it never exits on its own: its idle shutdown
// is off by default. Every run that touched a browser - the typed browser_auth
// tool, or the model running `agent-browser` from bash - therefore left a
// daemon and its Chrome behind. They piled up across runs in long-lived
// containers, and the next run reused the leftover `default` daemon, inheriting
// another target's live cookies and racing any run that shared it.
//
// Begin gives a run a private AGENT_BROWSER_SOCKET_DIR, where agent-browser
// keeps the pid file and socket of every daemon it starts, and hands it to
// the run's subprocesses through the context (procutil.WithEnv), so concurrent
// runs in one server process stay apart. The returned end function runs
// `agent-browser close --all` against that directory only - it can never close
// an operator's own sessions - and removes it. A default idle timeout is the
// backstop for a run that dies before end runs.
package agentbrowser

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/vigolium/vigolium/pkg/procutil"
)

const (
	// EnvSocketDir is where agent-browser keeps each daemon's pid file and
	// socket. An operator who sets it keeps full control: Begin then leaves
	// the run's environment alone and closes nothing.
	EnvSocketDir = "AGENT_BROWSER_SOCKET_DIR"
	// EnvIdleTimeout shuts a daemon down after that many ms without a command.
	// The daemon reads it when it starts, from the spawning CLI's environment.
	EnvIdleTimeout = "AGENT_BROWSER_IDLE_TIMEOUT_MS"

	// DefaultIdleTimeout applies when the operator has not set EnvIdleTimeout.
	// It only matters when end never runs (the process was killed): a run that
	// finishes closes its daemons itself. It is long because an agent may run
	// a multi-minute native scan between two browser steps and expects the
	// logged-in browser to still be there.
	DefaultIdleTimeout = 30 * time.Minute

	closeTimeout = 20 * time.Second

	// maxSocketBase bounds the parent of the run directory. A Unix socket path
	// is limited to ~104 bytes on macOS, and agent-browser names each socket
	// after its session, which the model chooses; macOS's per-user TMPDIR
	// alone runs to ~50 bytes.
	maxSocketBase = 32
)

// Begin scopes the agent-browser daemons started under the returned context
// to this run. binary is agent.browser.binary_path ("" = agent-browser on
// PATH); it is only used to close the daemons. Call end when the run is over.
//
// A ctx that already carries a socket dir belongs to an outer run (the
// autopilot pipeline's auth preflight and operator agent, swarm phases): the
// nested run shares its browsers and end is a no-op, so it cannot close them
// under the outer run.
//
// Begin never fails the run: if it cannot create the directory, it logs and
// returns ctx unchanged, which is the pre-scope behaviour.
func Begin(ctx context.Context, binary string) (context.Context, func()) {
	noop := func() {}
	if socketDir(ctx) != "" || strings.TrimSpace(os.Getenv(EnvSocketDir)) != "" {
		return ctx, noop
	}

	dir, err := os.MkdirTemp(socketBase(), "vab-")
	if err != nil {
		zap.L().Debug("agent-browser: could not create a per-run socket dir; daemons will not be closed at run end", zap.Error(err))
		return ctx, noop
	}

	entries := []string{EnvSocketDir + "=" + dir}
	if strings.TrimSpace(os.Getenv(EnvIdleTimeout)) == "" {
		entries = append(entries, EnvIdleTimeout+"="+strconv.FormatInt(DefaultIdleTimeout.Milliseconds(), 10))
	}
	return procutil.WithEnv(ctx, entries...), func() { closeScope(dir, binary) }
}

// socketDir returns the socket dir ctx carries from an enclosing Begin, or "".
func socketDir(ctx context.Context) string {
	prefix := EnvSocketDir + "="
	for _, e := range procutil.ContextEnv(ctx) {
		if v, ok := strings.CutPrefix(e, prefix); ok {
			return v
		}
	}
	return ""
}

// socketBase picks a short parent directory for the run's socket dir.
func socketBase() string {
	base := os.TempDir()
	if runtime.GOOS == "windows" || len(base) <= maxSocketBase {
		return base
	}
	if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
		return "/tmp"
	}
	return base
}

// closeScope closes every daemon in dir and removes it. A dir nothing ran in
// is just removed, so runs that never used a browser spawn no process.
func closeScope(dir, binary string) {
	if hasDaemons(dir) {
		if err := closeAll(dir, binary); err != nil {
			// Leave the directory so the operator can close what is left by
			// hand; the idle timeout still reaps the daemons.
			zap.L().Warn("agent-browser: could not close this run's browser sessions",
				zap.String("socket_dir", dir), zap.Error(err),
				zap.String("manual_cleanup", EnvSocketDir+"="+dir+" agent-browser close --all"))
			return
		}
	}
	_ = os.RemoveAll(dir)
}

// hasDaemons reports whether agent-browser left a pid file or socket in dir.
func hasDaemons(dir string) bool {
	for _, pattern := range []string{"*.pid", "*.sock"} {
		if m, _ := filepath.Glob(filepath.Join(dir, pattern)); len(m) > 0 {
			return true
		}
	}
	return false
}

// closeAll runs `agent-browser close --all` scoped to dir. It uses a fresh
// context: end usually runs after the run's context was cancelled.
func closeAll(dir, binary string) error {
	bin, err := ResolveBinary(binary)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), closeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "close", "--all")
	cmd.Env = procutil.EnvWith(os.Environ(), EnvSocketDir+"="+dir)
	// Run from the scope dir so a project agent-browser.json in the
	// caller's working directory cannot redirect the close.
	cmd.Dir = dir
	procutil.SetupProcessGroup(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s close --all: %w: %s", bin, err, strings.TrimSpace(string(out)))
	}
	// The daemons remove their pid files and sockets as they exit, which can
	// trail the CLI's reply by a moment.
	for deadline := time.Now().Add(3 * time.Second); hasDaemons(dir); {
		if time.Now().After(deadline) {
			return fmt.Errorf("%s close --all left daemons behind: %s", bin, strings.TrimSpace(string(out)))
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil
}

// ResolveBinary honours a configured agent.browser.binary_path (absolute,
// relative or a bare name) and falls back to agent-browser on PATH.
func ResolveBinary(configured string) (string, error) {
	name := strings.TrimSpace(configured)
	if name == "" {
		name = "agent-browser"
	}
	return exec.LookPath(name)
}
