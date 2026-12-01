package jsext

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grafana/sobek"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vigolium/vigolium/pkg/httpstack"
	"github.com/vigolium/vigolium/pkg/types"
)

// The HTTP stack takes a reference on the process-wide network dialer, so one
// stack serves every test in this binary and is released when it exits.
var (
	httpHelperStackOnce sync.Once
	httpHelperStack     *httpstack.Stack
	httpHelperStackErr  error
)

// newHTTPHelperVM returns a VM with the full vigolium.* API wired to a real
// requester, so vigolium.http.* helpers send real requests to a test server.
func newHTTPHelperVM(t *testing.T) *sobek.Runtime {
	t.Helper()
	httpHelperStackOnce.Do(func() {
		opts := types.DefaultOptions()
		opts.ClusterRequests = false // a cached response would hide a request from the server
		opts.Timeout = 10 * time.Second
		httpHelperStack, httpHelperStackErr = httpstack.New(httpstack.Config{Options: opts, MaxHosts: 100})
	})
	require.NoError(t, httpHelperStackErr)
	vm := sobek.New()
	SetupAPI(vm, APIOptions{HTTPClient: httpHelperStack.Requester})
	return vm
}

// helperRequest is what a test server saw of one request.
type helperRequest struct {
	N      int32 // arrival order, from 1
	Method string
	Path   string
	Header http.Header
	Body   string
}

// helperServer is a loopback test server that counts and records every request
// it receives, so a test asserts on what was sent and not only on what the
// script returned.
type helperServer struct {
	*httptest.Server
	hits atomic.Int32
	mu   sync.Mutex
	seen []helperRequest
}

// newHelperServer starts a server that records each request and then lets
// respond answer it.
func newHelperServer(t *testing.T, respond func(w http.ResponseWriter, req helperRequest)) *helperServer {
	t.Helper()
	s := &helperServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := helperRequest{N: s.hits.Add(1), Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: string(body)}
		s.mu.Lock()
		s.seen = append(s.seen, req)
		s.mu.Unlock()
		respond(w, req)
	}))
	t.Cleanup(s.Close)
	return s
}

// requests returns what the server has received so far.
func (s *helperServer) requests() []helperRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]helperRequest(nil), s.seen...)
}

// helperVM returns a VM whose scripts reach srv through the BASE variable
// (the server URL) and the HOST variable (its host:port). Scripts build URLs
// as BASE + "/path"; the URL is never concatenated into script source.
func helperVM(t *testing.T, srv *helperServer) *sobek.Runtime {
	t.Helper()
	vm := newHTTPHelperVM(t)
	require.NoError(t, vm.Set("BASE", srv.URL))
	require.NoError(t, vm.Set("HOST", srv.Listener.Addr().String()))
	return vm
}

func TestHTTPHelper_HarnessRoundTrip(t *testing.T) {
	srv := newHelperServer(t, func(w http.ResponseWriter, _ helperRequest) {
		_, _ = io.WriteString(w, "pong")
	})
	vm := helperVM(t, srv)

	resp := runJS(t, vm, `vigolium.http.get(BASE + "/ping")`).ToObject(vm)
	assert.Equal(t, int64(200), resp.Get("status").ToInteger())
	assert.Equal(t, "pong", resp.Get("body").String())

	reqs := srv.requests()
	require.Len(t, reqs, 1, "the server saw exactly one request")
	assert.Equal(t, int32(1), srv.hits.Load())
	assert.Equal(t, http.MethodGet, reqs[0].Method)
	assert.Equal(t, "/ping", reqs[0].Path)
}
