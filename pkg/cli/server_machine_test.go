package cli

import (
	"bufio"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// machineServer is a `server -j` child that has printed its server.ready line.
type machineServer struct {
	cmd  *exec.Cmd
	port int
	// lines carries the rest of stdout and closes once the child is reaped.
	lines <-chan string
}

// startMachineServer starts `server -j` on st and waits for its ready line.
func startMachineServer(t *testing.T, st *c6Store) *machineServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	full := []string{"--db", st.db, "server", "-A", "--host", "127.0.0.1", "--service-port", itoa(int64(port)), "-j"}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFindingLifecycleChild$", "-test.v=false")
	env := []string{c6ChildEnv + "=" + strings.Join(full, "\x1f"), "HOME=" + st.home, "NO_COLOR=1"}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "HOME=") && !strings.HasPrefix(kv, "VIGOLIUM_") {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	// Drain stdout, then reap the child, so an exited server is not left a
	// zombie that still looks alive to `server stop`.
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
		_ = cmd.Wait()
		close(lines)
	}()
	var ready map[string]any
	select {
	case line := <-lines:
		if err := json.Unmarshal([]byte(line), &ready); err != nil {
			t.Fatalf("first stdout line is not JSON: %q", line)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no server.ready line")
	}
	if ready["type"] != "server.ready" || ready["auth"] != "none" || int(ready["pid"].(float64)) != cmd.Process.Pid {
		t.Fatalf("server.ready = %v", ready)
	}
	return &machineServer{cmd: cmd, port: port, lines: lines}
}

// `server -j` prints exactly one server.ready line on stdout once it is
// bound, logs to stderr, records a pidfile; `server status` sees it and
// `server stop` stops it.
func TestServerMachineModeStatusStop(t *testing.T) {
	st := seedC6Store(t)
	srv := startMachineServer(t, st)
	port, lines := srv.port, srv.lines

	code, out, errOut := st.run(t, "server", "status", "-j")
	if code != 0 || !strings.Contains(out, `"running":true`) || !strings.Contains(out, `"health_pid_matches":true`) {
		t.Fatalf("server status: exit %d\n%s\n%s", code, out, errOut)
	}
	code, out, errOut = st.run(t, "server", "stop", "--port", itoa(int64(port)), "-j")
	if code != 0 || !strings.Contains(out, `"stopped":true`) {
		t.Fatalf("server stop: exit %d\n%s\n%s", code, out, errOut)
	}
	// Nothing else reached stdout: the access log and banner went to stderr.
	for line := range lines {
		t.Fatalf("extra stdout line after server.ready: %q", line)
	}
	if _, err := os.Stat(serverPidPathIn(st.home, port)); !os.IsNotExist(err) {
		t.Fatalf("pidfile left after a clean stop: %v", err)
	}
	if code, out, _ := st.run(t, "server", "stop", "--port", itoa(int64(port)), "-j"); code != 1 {
		t.Fatalf("server stop with no server: exit %d\n%s", code, out)
	}
}

// A SIGTERM sent the moment the server says it is ready gets the graceful
// shutdown: the pidfile goes and the exit is clean.
func TestServerSignalRightAfterReady(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no SIGTERM")
	}
	st := seedC6Store(t)
	srv := startMachineServer(t, st)
	if err := srv.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for line := range srv.lines {
		t.Fatalf("extra stdout line after server.ready: %q", line)
	}
	if !srv.cmd.ProcessState.Success() {
		t.Errorf("server ended with %v, want a clean exit", srv.cmd.ProcessState)
	}
	if _, err := os.Stat(serverPidPathIn(st.home, srv.port)); !os.IsNotExist(err) {
		t.Errorf("pidfile left after SIGTERM: %v", err)
	}
}

func serverPidPathIn(home string, port int) string {
	return home + "/.vigolium/server/" + itoa(int64(port)) + ".json"
}

// `server --host ::1` binds the IPv6 loopback and the no-auth DNS-rebinding
// guard sees it as loopback: a browser request that reached it under another
// name is refused, one under its own address is not.
func TestServerIPv6LoopbackHostBindsAndGuards(t *testing.T) {
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	st := seedC6Store(t)
	full := []string{"--db", st.db, "server", "-A", "--host", "::1", "--service-port", itoa(int64(port)), "-j"}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFindingLifecycleChild$", "-test.v=false")
	env := []string{c6ChildEnv + "=" + strings.Join(full, "\x1f"), "HOME=" + st.home, "NO_COLOR=1"}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "HOME=") && !strings.HasPrefix(kv, "VIGOLIUM_") {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()

	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
		_ = cmd.Wait()
	}()
	var ready map[string]any
	select {
	case line, ok := <-lines:
		if !ok {
			t.Fatal("server exited before server.ready")
		}
		if err := json.Unmarshal([]byte(line), &ready); err != nil {
			t.Fatalf("first stdout line is not JSON: %q", line)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no server.ready line")
	}
	addr := net.JoinHostPort("::1", itoa(int64(port)))
	if ready["addr"] != addr {
		t.Fatalf("server.ready addr = %v, want %s", ready["addr"], addr)
	}

	get := func(host string) int {
		req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/api/projects", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := get("rebind.example:" + itoa(int64(port))); code != http.StatusForbidden {
		t.Fatalf("rebinding Host on a ::1 bind: status %d, want 403", code)
	}
	if code := get(addr); code == http.StatusForbidden {
		t.Fatalf("own-address Host on a ::1 bind refused (403)")
	}
}
