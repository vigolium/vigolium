package runner

import (
	"context"
	"sync"
	"time"

	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// The resolver's own cases (closed port, 80/443, self-signed TLS) live with the
// shared implementation in pkg/portsweep/scheme_test.go. The two below pin that
// the sweep reaches it with the sweep's policy (http first, handshake on an
// explicit non-standard port).

func hostPortOf(t *testing.T, raw string) (string, string) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u.Hostname(), u.Port()
}

// TestResolveSweepSchemePlaintextPort covers the regression-guard half: a
// schemeless target on an open plaintext port must still resolve to http, so
// every host that answers today produces a byte-identical record.
func TestResolveSweepSchemePlaintextPort(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("plain"))
	}))
	defer srv.Close()

	host, port := hostPortOf(t, srv.URL)
	got := resolveSweepScheme(context.Background(), host, port, "")
	if got.outcome != sweepOpen {
		t.Fatal("an open plaintext port must be reachable")
	}
	if want := "http://" + net.JoinHostPort(host, port); got.url != want {
		t.Errorf("url = %q, want %q", got.url, want)
	}
}

// TestResolveSweepSchemeTLSPort is the headline case: a TLS-only service on a
// non-standard port, given schemeless, used to be reported dead because the
// port alone cannot say which transport it speaks. A connect answers "open",
// and only the handshake answers "TLS".
func TestResolveSweepSchemeTLSPort(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("tls"))
	}))
	defer srv.Close()

	host, port := hostPortOf(t, srv.URL)
	got := resolveSweepScheme(context.Background(), host, port, "")
	if got.outcome != sweepOpen {
		t.Fatal("an open TLS port must be reachable")
	}
	if want := "https://" + net.JoinHostPort(host, port); got.url != want {
		t.Errorf("url = %q, want %q — a TLS-only host is still being probed over http", got.url, want)
	}
}

// TestSplitSweepTargetCarriesPath pins that the path and query survive the
// rewrite. Dropping them would silently re-point every target that named one.
func TestSplitSweepTargetCarriesPath(t *testing.T) {
	host, port, rest, ok := splitSweepTarget("http://example.test:8443/a/b?q=1")
	if !ok || host != "example.test" || port != "8443" || rest != "/a/b?q=1" {
		t.Fatalf("got host=%q port=%q rest=%q ok=%v", host, port, rest, ok)
	}
	// IPv6 literals split on the brackets, not on the last colon.
	host, port, _, ok = splitSweepTarget("http://[::1]:8443/")
	if !ok || host != "::1" || port != "8443" {
		t.Errorf("IPv6: host=%q port=%q ok=%v", host, port, ok)
	}
}

// TestApplyResolvedSchemes pins the three outcomes the target list can have:
// rewritten, dropped, or passed through untouched.
func TestApplyResolvedSchemes(t *testing.T) {
	targets := []string{"http://guessed.test", "http://explicit.test", "http://dead.test"}
	resolved := map[string]sweepScheme{
		"http://guessed.test": {url: "https://guessed.test", outcome: sweepOpen},
		"http://dead.test":    {outcome: sweepClosed},
	}
	out, dropped := applyResolvedSchemes(targets, resolved)
	want := []string{"https://guessed.test", "http://explicit.test"}
	if len(out) != len(want) {
		t.Fatalf("got %v, want %v", out, want)
	}
	for i := range want {
		if out[i] != want[i] {
			t.Errorf("out[%d] = %q, want %q", i, out[i], want[i])
		}
	}
	if dropped != 1 {
		t.Errorf("dropped = %d, want 1 — the summary's \"did not respond\" count depends on this", dropped)
	}
}

// A name with no address is never connected to, and is counted apart from a
// closed port.
func TestResolveSweepSchemeUnresolved(t *testing.T) {
	prev := sweepLookup
	sweepLookup = func(context.Context, string) (a, aaaa, cname []string) { return nil, nil, nil }
	t.Cleanup(func() { sweepLookup = prev })
	got := resolveSweepScheme(context.Background(), "gone.test", "", "")
	if got.outcome != sweepUnresolved {
		t.Errorf("%+v; a name with no address is unresolved and unreachable", got)
	}
}

// The connect goes to the address the lookup answered, never to the name: the
// name here cannot resolve, so reaching the listener proves it.
func TestResolveSweepSchemeDialsTheLookedUpAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	_, port := hostPortOf(t, srv.URL)
	prev := sweepLookup
	sweepLookup = func(context.Context, string) (a, aaaa, cname []string) { return []string{"127.0.0.1"}, nil, nil }
	t.Cleanup(func() { sweepLookup = prev })
	got := resolveSweepScheme(context.Background(), "never-resolves.invalid", port, "")
	if got.outcome != sweepOpen || got.url != "http://never-resolves.invalid:"+port {
		t.Errorf("%+v; want the looked-up address dialled and the name kept in the URL", got)
	}
}

// The scheme stage's pool never exceeds probeSchemeConnectWorkers, however wide
// the barrier policy runs: every worker may hold a connect nothing answers.
func TestSchemeStageWidthIsCapped(t *testing.T) {
	if got := min(sweepFanOutWidth(25), probeSchemeConnectWorkers); got != probeSchemeConnectWorkers {
		t.Errorf("width at the default concurrency = %d, want %d", got, probeSchemeConnectWorkers)
	}
	var mu sync.Mutex
	inFlight, widest := 0, 0
	items := make([]int, 200)
	sweepFanOutWorkers(context.Background(), probeSchemeConnectWorkers, items, func(int) {
		mu.Lock()
		inFlight++
		widest = max(widest, inFlight)
		mu.Unlock()
		time.Sleep(2 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
	})
	if widest > probeSchemeConnectWorkers {
		t.Errorf("%d workers ran at once, want at most %d", widest, probeSchemeConnectWorkers)
	}
}
