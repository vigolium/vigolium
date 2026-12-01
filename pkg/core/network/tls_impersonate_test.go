package network

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/types"
)

// Extension IDs Chrome sends and crypto/tls never does.
const (
	extALPSNew = 17613  // application_settings (new codepoint)
	extECH     = 0xfe0d // encrypted_client_hello (GREASE ECH)
)

// helloRecorder is a TLS test server that records every ClientHello it sees.
type helloRecorder struct {
	srv    *httptest.Server
	mu     sync.Mutex
	hellos []*tls.ClientHelloInfo
}

// newHelloRecorder starts the server; a non-zero onlyVersion pins it to that
// TLS version.
func newHelloRecorder(t *testing.T, onlyVersion uint16) *helloRecorder {
	t.Helper()
	r := &helloRecorder{}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	r.srv.TLS = &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			r.mu.Lock()
			r.hellos = append(r.hellos, h)
			r.mu.Unlock()
			return nil, nil
		},
	}
	if onlyVersion != 0 {
		r.srv.TLS.MinVersion = onlyVersion
		r.srv.TLS.MaxVersion = onlyVersion
	}
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

func (r *helloRecorder) addr() string { return r.srv.Listener.Addr().String() }

func (r *helloRecorder) recorded() []*tls.ClientHelloInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.hellos)
}

func testDialTLS(t *testing.T, mode string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	t.Helper()
	d, err := NewDialer(&types.Options{})
	if err != nil {
		t.Fatalf("NewDialer: %v", err)
	}
	t.Cleanup(d.Close)
	return DialTLSFor(d, mode)
}

func dialOnce(t *testing.T, dial func(ctx context.Context, network, addr string) (net.Conn, error), addr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = conn.Close()
}

func hasExt(h *tls.ClientHelloInfo, id uint16) bool { return slices.Contains(h.Extensions, id) }

func TestDialTLSFor_ChromeSendsChromeHello(t *testing.T) {
	r := newHelloRecorder(t, 0)
	dial := testDialTLS(t, TLSImpersonateChrome)
	const dials = 5
	for range dials {
		dialOnce(t, dial, r.addr())
	}
	hellos := r.recorded()
	if len(hellos) != dials {
		t.Fatalf("server saw %d hellos, want %d", len(hellos), dials)
	}
	orders := map[string]bool{}
	for _, h := range hellos {
		if !hasExt(h, extALPSNew) || !hasExt(h, extECH) {
			t.Errorf("hello lacks Chrome's ALPS/ECH extensions: %v", h.Extensions)
		}
		if !slices.Equal(h.SupportedProtos, []string{"http/1.1"}) {
			t.Errorf("ALPN = %v, want [http/1.1]", h.SupportedProtos)
		}
		orders[fmt.Sprint(h.Extensions)] = true
	}
	// Chrome shuffles its extensions per connection; a spec reused across
	// dials would send one order every time.
	if len(orders) < 2 {
		t.Errorf("extension order identical across %d dials", dials)
	}
}

func TestDialTLSFor_OffSendsStockHello(t *testing.T) {
	for _, mode := range []string{"", TLSImpersonateOff, "bogus"} {
		r := newHelloRecorder(t, 0)
		dialOnce(t, testDialTLS(t, mode), r.addr())
		if h := r.recorded(); len(h) != 1 || hasExt(h[0], extALPSNew) {
			t.Errorf("mode %q: want one stock hello, got %d (ALPS=%v)", mode, len(h), len(h) > 0 && hasExt(h[0], extALPSNew))
		}
	}
}

func TestDialTLSFor_RandomHandshakes(t *testing.T) {
	r := newHelloRecorder(t, 0)
	dialOnce(t, testDialTLS(t, TLSImpersonateRandom), r.addr())
}

// A server that refuses the Chrome hello (here: TLS 1.0 only) is reached with
// the stock handshake, and later dials go straight to it.
func TestDialTLSFor_FallsBackToStockAndRemembers(t *testing.T) {
	r := newHelloRecorder(t, tls.VersionTLS10)
	dial := testDialTLS(t, TLSImpersonateChrome)
	dialOnce(t, dial, r.addr())
	dialOnce(t, dial, r.addr())
	var chrome int
	for _, h := range r.recorded() {
		if hasExt(h, extALPSNew) {
			chrome++
		}
	}
	if chrome != 1 {
		t.Errorf("server saw %d Chrome hellos, want 1 (the refused first try only)", chrome)
	}
}

func TestImpersonationRefused_DialErrorsAreNot(t *testing.T) {
	dialErr := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	if impersonationRefused(context.Background(), dialErr) {
		t.Errorf("connection refused treated as a refused handshake: %v", dialErr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if impersonationRefused(ctx, &net.OpError{Op: "remote error"}) {
		t.Error("cancelled context still falls back")
	}
}
