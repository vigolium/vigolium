package server

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/server/mitm"
)

// countingOrigin is an HTTP or HTTPS origin that counts accepted connections.
func countingOrigin(t *testing.T, useTLS bool, h http.HandlerFunc) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var conns atomic.Int64
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	if useTLS {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv, &conns
}

// reuseProxyClient returns a client routed through a new ingest proxy that
// intercepts HTTPS and records nothing.
func reuseProxyClient(t *testing.T) *http.Client {
	t.Helper()
	ca, err := mitm.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	pu, err := url.Parse(startProxy(t, newIngestProxy("127.0.0.1:0", nil, nil, nil, nil, nil, ca, true, nil)))
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	tr := &http.Transport{
		Proxy:               http.ProxyURL(pu),
		MaxIdleConnsPerHost: 100,
		TLSClientConfig:     &tls.Config{RootCAs: caCertPool(t, ca), MinVersion: tls.VersionTLS12},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

func eachScheme(t *testing.T, f func(t *testing.T, useTLS bool)) {
	t.Run("http", func(t *testing.T) { f(t, false) })
	t.Run("https", func(t *testing.T) { f(t, true) })
}

// TestIngestProxy_ReusesParallelUpstreamConns: rounds of parallel requests must
// share one set of upstream connections. With Go's default of 2 idle connections
// per host, every round after the first re-dials all but 2.
func TestIngestProxy_ReusesParallelUpstreamConns(t *testing.T) {
	const parallel, rounds = 12, 8
	eachScheme(t, func(t *testing.T, useTLS bool) {
		arrived, release := make(chan struct{}, parallel), make(chan struct{})
		origin, conns := countingOrigin(t, useTLS, func(w http.ResponseWriter, r *http.Request) {
			arrived <- struct{}{}
			<-release
			_, _ = io.WriteString(w, "ok")
		})
		client := reuseProxyClient(t)

		for range rounds {
			var wg sync.WaitGroup
			for range parallel {
				wg.Go(func() {
					resp, err := client.Get(origin.URL)
					if err != nil {
						t.Errorf("GET: %v", err)
						return
					}
					defer func() { _ = resp.Body.Close() }()
					if b, _ := io.ReadAll(resp.Body); string(b) != "ok" {
						t.Errorf("status %d, body %q", resp.StatusCode, b)
					}
				})
			}
			// Hold every response until all requests are in, so each needs its
			// own connection.
			for range parallel {
				select {
				case <-arrived:
				case <-time.After(10 * time.Second):
					t.Error("requests did not reach the origin")
				}
			}
			for range parallel {
				release <- struct{}{}
			}
			wg.Wait()
		}
		// A connection goes idle just after its body ends, so allow some slack.
		if got := conns.Load(); got > 3*parallel {
			t.Errorf("%d upstream connections for %d rounds of %d parallel requests, want about %d", got, rounds, parallel, parallel)
		}
	})
}

// TestIngestProxy_DroppedReusedConn covers an origin that closes a kept-alive
// connection instead of answering. A GET is sent once more, and only once however
// many idle connections are pooled. A POST is never sent twice.
func TestIngestProxy_DroppedReusedConn(t *testing.T) {
	const parallel = 6
	eachScheme(t, func(t *testing.T, useTLS bool) {
		var mu sync.Mutex
		seen := map[string]int{}
		var warm sync.WaitGroup
		origin, _ := countingOrigin(t, useTLS, func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			seen[r.URL.Path]++
			n := seen[r.URL.Path]
			mu.Unlock()
			switch {
			case r.URL.Path == "/warm":
				warm.Done()
				warm.Wait()
			case r.URL.Path == "/drop-once" && n == 1, strings.HasPrefix(r.URL.Path, "/drop-always"):
				panic(http.ErrAbortHandler)
			}
			_, _ = io.WriteString(w, "ok"+string(body))
		})
		client := reuseProxyClient(t)
		do := func(method, path, body string) int {
			req, err := http.NewRequest(method, origin.URL+path, strings.NewReader(body))
			if err != nil {
				t.Errorf("NewRequest: %v", err)
				return 0
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Errorf("%s %s: %v", method, path, err)
				return 0
			}
			defer func() { _ = resp.Body.Close() }()
			_, _ = io.Copy(io.Discard, resp.Body)
			return resp.StatusCode
		}
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			body := ""
			if method == http.MethodPost {
				body = "payload"
			}
			warm.Add(parallel)
			var wg sync.WaitGroup
			for range parallel {
				wg.Go(func() { do(method, "/warm", body) })
			}
			wg.Wait()
		}

		for _, tc := range []struct {
			method, path, body string
			status, seen       int
		}{
			{http.MethodGet, "/drop-once", "", http.StatusOK, 2},
			{http.MethodGet, "/drop-always-get", "", http.StatusBadGateway, 2},
			{http.MethodPost, "/drop-always-post", "payload", http.StatusBadGateway, 1},
			{http.MethodPost, "/drop-always-empty-post", "", http.StatusBadGateway, 1},
			{http.MethodDelete, "/drop-always-delete", "", http.StatusBadGateway, 1},
			{http.MethodGet, "/drop-always-get-body", "payload", http.StatusBadGateway, 1},
		} {
			if got := do(tc.method, tc.path, tc.body); got != tc.status {
				t.Errorf("%s %s: status %d, want %d", tc.method, tc.path, got, tc.status)
			}
			mu.Lock()
			if got := seen[tc.path]; got != tc.seen {
				t.Errorf("%s %s reached the origin %d times, want %d", tc.method, tc.path, got, tc.seen)
			}
			mu.Unlock()
		}
	})
}

func TestProxyIdleBudget(t *testing.T) {
	for limit, want := range map[uint64]int{
		0: 100, 8: 1, 256: 16, 1024: 64, 4096: 100, 1<<64 - 1: 100,
	} {
		if got := proxyIdleBudget(limit); got != want {
			t.Errorf("proxyIdleBudget(%d) = %d, want %d", limit, got, want)
		}
	}
}
