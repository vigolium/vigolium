//go:build unix

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/agent"
	"github.com/vigolium/vigolium/pkg/database"
)

// Each long-running command is run as the real binary would run it (Execute in
// a re-exec'd child with its own HOME and --db), interrupted with a real SIGINT
// once it is provably mid-run, and held to the interrupted contract: exit 5,
// one -j document whose error.code is `interrupted`, and the command's normal
// cleanup. Everything it talks to is a local fake: httptest servers for the
// target and the model provider, a UDP socket that never answers for DNS, and
// a fake driver for the audit harness.

const (
	signalChildEnv = "VIGOLIUM_SIGCHILD_ARGS"
	// signalChildFakeAudit names a file the fake audit driver creates once it
	// is running, then blocks until the run is cancelled.
	signalChildFakeAudit = "VIGOLIUM_SIGCHILD_FAKE_AUDIT"
)

func TestCommandSignalChild(t *testing.T) {
	raw := os.Getenv(signalChildEnv)
	if raw == "" {
		t.Skip("child process helper")
	}
	if ready := os.Getenv(signalChildFakeAudit); ready != "" {
		auditDriversFeasible = func(string) error { return nil }
		runAuditDrivers = func(ctx context.Context, driver, parentSessionDir, _, _, _ string,
			_ *config.Settings, _ *database.Repository, _ bool, _ agent.AuthOverride) []*driverPlan {
			_ = os.WriteFile(ready, []byte("running"), 0o600)
			<-ctx.Done()
			return []*driverPlan{{name: driver, sessionDir: filepath.Join(parentSessionDir, driver), runErr: ctx.Err()}}
		}
	}
	os.Args = append([]string{"vigolium"}, strings.Split(raw, "\x1f")...)
	Execute()
	os.Exit(0)
}

// signalChild is a running child command.
type signalChild struct {
	cmd      *exec.Cmd
	out, err lockedBuffer
	// exited is closed once the child has been waited for; waitErr is then
	// its result.
	exited  chan struct{}
	waitErr error
}

// lockedBuffer is a bytes.Buffer the child's output copier and the test can
// both touch: a failure message reads it while the child is still writing.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startSignalChild(t *testing.T, e *b5Env, extraEnv []string, args ...string) *signalChild {
	t.Helper()
	argv := append([]string{"--db", e.db}, args...)
	c := &signalChild{exited: make(chan struct{})}
	c.cmd = exec.Command(os.Args[0], "-test.run=^TestCommandSignalChild$", "-test.v=false")
	env := []string{signalChildEnv + "=" + strings.Join(argv, "\x1f"), "HOME=" + e.home, "VIGOLIUM_DISABLE_UPDATE_CHECK=1"}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == "HOME" || strings.HasPrefix(name, "VIGOLIUM_") || strings.Contains(strings.ToLower(name), "proxy") ||
			strings.Contains(name, "API_KEY") || strings.Contains(name, "ANTHROPIC") || strings.Contains(name, "OPENAI") {
			continue
		}
		env = append(env, kv)
	}
	c.cmd.Env = append(env, extraEnv...)
	c.cmd.Stdout, c.cmd.Stderr = &c.out, &c.err
	require.NoError(t, c.cmd.Start())
	go func() {
		c.waitErr = c.cmd.Wait()
		close(c.exited)
	}()
	t.Cleanup(func() {
		select {
		case <-c.exited:
		default:
			_ = c.cmd.Process.Kill()
			<-c.exited
		}
	})
	return c
}

// waitReady waits until ready fires, failing (with the child's stderr) if the
// child exits first or nothing happens within the deadline.
func (c *signalChild) waitReady(t *testing.T, ready <-chan struct{}, within time.Duration) {
	t.Helper()
	select {
	case <-ready:
	case <-c.exited:
		t.Fatalf("child exited before it was mid-run (%v)\nstdout:\n%s\nstderr:\n%s", c.waitErr, c.out.String(), c.err.String())
	case <-time.After(within):
		t.Fatalf("child was not mid-run within %s\nstderr:\n%s", within, c.err.String())
	}
}

// interrupt sends SIGINT and returns the exit code once the child has ended.
func (c *signalChild) interrupt(t *testing.T, within time.Duration) (code int, stdout, stderr string) {
	t.Helper()
	require.NoError(t, c.cmd.Process.Signal(syscall.SIGINT))
	select {
	case <-c.exited:
	case <-time.After(within):
		_ = c.cmd.Process.Kill()
		<-c.exited
		t.Fatalf("child did not finish within %s of SIGINT\nstderr:\n%s", within, c.err.String())
	}
	err := c.waitErr
	var ee *exec.ExitError
	switch {
	case err == nil:
		code = 0
	case errors.As(err, &ee):
		code = ee.ExitCode()
	default:
		t.Fatalf("wait child: %v", err)
	}
	return code, c.out.String(), c.err.String()
}

// requireInterruptedDoc asserts the -j contract of an interrupted run: one
// document on stdout, ok:false, error.code interrupted.
func requireInterruptedDoc(t *testing.T, code int, stdout, stderr string) map[string]any {
	t.Helper()
	require.Equal(t, ExitIncomplete, code, "an interrupted run exits 5\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
	doc := oneDoc(t, stdout, stderr)
	require.Equal(t, false, doc["ok"], "doc: %v", doc)
	errObj, _ := doc["error"].(map[string]any)
	require.Equal(t, "interrupted", errObj["code"], "error: %v", doc["error"])
	return doc
}

// heldRequestServer answers every request at once except the ones block selects,
// which it holds until the client goes away; ready fires on the first held
// request.
func heldRequestServer(t *testing.T, block func(*http.Request) bool) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	ready := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if block(r) {
			once.Do(func() { close(ready) })
			select {
			case <-r.Context().Done():
			case <-release:
			}
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>hello</body></html>"))
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	return srv, ready
}

func TestFuzzInterruptedExits5(t *testing.T) {
	target, ready := heldRequestServer(t, func(r *http.Request) bool {
		return strings.Contains(r.URL.RawQuery, "zzpay")
	})
	e := newB5Env(t)
	args := []string{"fuzz", target.URL + "/?q=FUZZ", "-j"}
	for i := 0; i < 8; i++ {
		args = append(args, "-p", fmt.Sprintf("zzpay%d", i))
	}
	c := startSignalChild(t, e, nil, args...)
	c.waitReady(t, ready, 90*time.Second)
	code, stdout, stderr := c.interrupt(t, 60*time.Second)
	doc := requireInterruptedDoc(t, code, stdout, stderr)
	// The summary of what was sent before the signal is the document.
	require.Equal(t, "fuzz", doc["command"], "doc: %v", doc)
}

func TestReplayInterruptedExits5(t *testing.T) {
	target, ready := heldRequestServer(t, func(r *http.Request) bool { return r.URL.Path == "/slow" })
	e := newB5Env(t)
	c := startSignalChild(t, e, nil, "replay", "-i", "curl "+target.URL+"/slow", "-j")
	c.waitReady(t, ready, 90*time.Second)
	code, stdout, stderr := c.interrupt(t, 60*time.Second)
	requireInterruptedDoc(t, code, stdout, stderr)
}

func TestDNSInterruptedExits5(t *testing.T) {
	// A resolver that reads the question and never answers.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	ready := make(chan struct{})
	go func() {
		buf := make([]byte, 1500)
		if _, _, err := pc.ReadFrom(buf); err == nil {
			close(ready)
		}
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()

	e := newB5Env(t)
	c := startSignalChild(t, e, nil, "dns", "a.example", "b.example", "--resolver", pc.LocalAddr().String(),
		"--timeout", "2m", "--type", "a", "--ignore-scope", "-j")
	c.waitReady(t, ready, 90*time.Second)
	start := time.Now()
	code, stdout, stderr := c.interrupt(t, 60*time.Second)
	requireInterruptedDoc(t, code, stdout, stderr)
	// The in-flight query was cancelled, not waited out for its 2m timeout.
	require.Less(t, time.Since(start), 30*time.Second)
}

func TestAuditInterruptedExits5(t *testing.T) {
	e := newB5Env(t)
	source := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(source, "main.go"), []byte("package main\n"), 0o600))
	readyFile := filepath.Join(t.TempDir(), "driver-running")
	ready := make(chan struct{})
	go func() {
		for {
			if _, err := os.Stat(readyFile); err == nil {
				close(ready)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()

	c := startSignalChild(t, e, []string{signalChildFakeAudit + "=" + readyFile},
		"audit", "--source", source, "--driver", "piolium", "-j")
	c.waitReady(t, ready, 90*time.Second)
	code, stdout, stderr := c.interrupt(t, 60*time.Second)
	doc := requireInterruptedDoc(t, code, stdout, stderr)
	require.Equal(t, "cancelled", doc["status"], "doc: %v", doc)

	// The run's row is finished, not left running.
	require.Equal(t, []string{"cancelled"}, agenticScanStatuses(t, e.db, "audit"))
}

func TestSwarmInterruptedExits5AndMergesIsolatedDB(t *testing.T) {
	target, _ := heldRequestServer(t, func(*http.Request) bool { return false })
	provider, ready := heldRequestServer(t, func(*http.Request) bool { return true })

	e := newB5Env(t)
	cfg := "agent:\n  olium:\n    provider: openai-compatible\n    custom_provider:\n      base_url: " + provider.URL + "/v1\n      model_id: m\n"
	require.NoError(t, os.WriteFile(filepath.Join(e.home, ".vigolium", "vigolium-configs.yaml"), []byte(cfg), 0o600))

	c := startSignalChild(t, e, nil, "agent", "swarm", "-t", target.URL+"/", "--intensity", "quick",
		"--no-preflight", "--db-isolate", "-j")
	c.waitReady(t, ready, 120*time.Second)
	code, stdout, stderr := c.interrupt(t, 90*time.Second)
	doc := requireInterruptedDoc(t, code, stdout, stderr)
	require.Equal(t, "cancelled", doc["status"], "doc: %v", doc)

	// The isolated database was merged into --db the way a normal end merges
	// it, carrying the run's row as cancelled rather than running.
	require.Equal(t, []string{"cancelled"}, agenticScanStatuses(t, e.db, "swarm"))
}

// agenticScanStatuses reads the status of every agentic_scans row of mode.
func agenticScanStatuses(t *testing.T, dbPath, mode string) []string {
	t.Helper()
	db := newDBAtPath(t, dbPath)
	var statuses []string
	require.NoError(t, db.NewSelect().Model((*database.AgenticScan)(nil)).Column("status").
		Where("mode = ?", mode).Scan(context.Background(), &statuses))
	return statuses
}
