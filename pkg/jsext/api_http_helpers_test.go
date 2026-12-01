package jsext

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	return newHTTPHelperVMWith(t, APIOptions{})
}

// newHTTPHelperVMWith is newHTTPHelperVM with extra API options (a database
// repository, a project). The requester is always the shared real one.
func newHTTPHelperVMWith(t *testing.T, opts APIOptions) *sobek.Runtime {
	t.Helper()
	httpHelperStackOnce.Do(func() {
		stackOpts := types.DefaultOptions()
		stackOpts.ClusterRequests = false // a cached response would hide a request from the server
		stackOpts.Timeout = 10 * time.Second
		httpHelperStack, httpHelperStackErr = httpstack.New(httpstack.Config{Options: stackOpts, MaxHosts: 100})
	})
	require.NoError(t, httpHelperStackErr)
	opts.HTTPClient = httpHelperStack.Requester
	vm := sobek.New()
	SetupAPI(vm, opts)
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
// Scripts run through runJS and jsString (headers_obj_test.go).
func helperVM(t *testing.T, srv *helperServer) *sobek.Runtime {
	t.Helper()
	return helperVMWith(t, srv, APIOptions{})
}

// helperVMWith is helperVM with extra API options (see newHTTPHelperVMWith).
func helperVMWith(t *testing.T, srv *helperServer, opts APIOptions) *sobek.Runtime {
	t.Helper()
	vm := newHTTPHelperVMWith(t, opts)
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

// ── csrf ─────────────────────────────────────────────────────────────────────

// csrfPages maps a path to a page that carries a token in one placement.
var csrfPages = map[string]string{
	"/form":   `<html><body><form method="post"><input type="hidden" name="csrf_token" value="FORM-TOKEN-1"></form></body></html>`,
	"/meta":   `<html><head><meta name="csrf-token" content="META-TOKEN-1"></head><body></body></html>`,
	"/rails":  `<html><head><meta name="csrf-param" content="authenticity_token"><meta name="csrf-token" content="RAILS-TOKEN-1"></head><body></body></html>`,
	"/both":   `<html><head><meta name="_csrf" content="META-TOKEN-2"></head><body><form method="post"><input type="hidden" name="csrf_token" value="FORM-TOKEN-1"></form></body></html>`,
	"/custom": `<html><body><form method="post"><input type="hidden" name="_my_tok" value="CUSTOM-TOKEN-1"></form></body></html>`,
	"/none":   `<html><body><form><input type="text" name="q" value="search"></form></body></html>`,
}

func newCSRFServer(t *testing.T) *helperServer {
	t.Helper()
	return newHelperServer(t, func(w http.ResponseWriter, req helperRequest) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, csrfPages[req.Path])
	})
}

func TestHTTPHelper_CSRF_Form(t *testing.T) {
	srv := newCSRFServer(t)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `JSON.stringify(vigolium.http.csrf(BASE + "/form"))`)
	assert.JSONEq(t, `{"token":"FORM-TOKEN-1","field_name":"csrf_token","source":"form"}`, got)

	reqs := srv.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, http.MethodGet, reqs[0].Method)
	assert.Equal(t, "/form", reqs[0].Path)
}

func TestHTTPHelper_CSRF_Meta(t *testing.T) {
	srv := newCSRFServer(t)
	vm := helperVM(t, srv)

	// Forms are searched before meta tags, so the page's form token wins...
	got := jsString(t, vm, `JSON.stringify(vigolium.http.csrf(BASE + "/both"))`)
	assert.JSONEq(t, `{"token":"FORM-TOKEN-1","field_name":"csrf_token","source":"form"}`, got)

	// ...unless source asks for the meta tag first.
	got = jsString(t, vm, `JSON.stringify(vigolium.http.csrf(BASE + "/both", {source: "meta"}))`)
	assert.JSONEq(t, `{"token":"META-TOKEN-2","field_name":"_csrf","source":"meta"}`, got)

	assert.Equal(t, int32(2), srv.hits.Load(), "one page fetch per call")
}

// Rails and Laravel emit <meta name="csrf-token" content="...">. The default
// field names find it; field_names is not needed.
func TestHTTPHelper_CSRF_MetaNamedCsrfToken(t *testing.T) {
	srv := newCSRFServer(t)
	vm := helperVM(t, srv)

	const want = `{"token":"META-TOKEN-1","field_name":"csrf-token","source":"meta"}`

	got := jsString(t, vm, `JSON.stringify(vigolium.http.csrf(BASE + "/meta"))`)
	assert.JSONEq(t, want, got, "default sources, default field names")

	got = jsString(t, vm, `JSON.stringify(vigolium.http.csrf(BASE + "/meta", {source: "meta"}))`)
	assert.JSONEq(t, want, got, "source: meta")

	// A Rails page also carries csrf-param, which names the form field and is
	// not the token.
	got = jsString(t, vm, `JSON.stringify(vigolium.http.csrf(BASE + "/rails"))`)
	assert.JSONEq(t, `{"token":"RAILS-TOKEN-1","field_name":"csrf-token","source":"meta"}`, got)

	assert.Equal(t, int32(3), srv.hits.Load(), "one page fetch per call")
}

// CHARACTERIZATION: CSRFOptions.source is documented as "where to look for the
// token", but it only chooses the source tried first. When that source has no
// token, every other source is still searched.
func TestHTTPHelper_CSRF_SourceIsTriedFirstNotExclusively(t *testing.T) {
	srv := newCSRFServer(t)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `JSON.stringify(vigolium.http.csrf(BASE + "/form", {source: "meta"}))`)
	assert.JSONEq(t, `{"token":"FORM-TOKEN-1","field_name":"csrf_token","source":"form"}`, got)
}

func TestHTTPHelper_CSRF_CustomFieldName(t *testing.T) {
	srv := newCSRFServer(t)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `JSON.stringify(vigolium.http.csrf(BASE + "/custom", {field_names: ["_my_tok"]}))`)
	assert.JSONEq(t, `{"token":"CUSTOM-TOKEN-1","field_name":"_my_tok","source":"form"}`, got)

	// The default names do not know that input.
	v := runJS(t, vm, `vigolium.http.csrf(BASE + "/custom")`)
	assert.True(t, sobek.IsNull(v), "got %v", v)
}

func TestHTTPHelper_CSRF_NoToken(t *testing.T) {
	srv := newCSRFServer(t)
	vm := helperVM(t, srv)

	v := runJS(t, vm, `vigolium.http.csrf(BASE + "/none")`)
	assert.True(t, sobek.IsNull(v), "got %v", v)
	assert.Equal(t, int32(1), srv.hits.Load(), "the page was fetched")

	v = runJS(t, vm, `vigolium.http.csrf("")`)
	assert.True(t, sobek.IsNull(v), "got %v", v)
	assert.Equal(t, int32(1), srv.hits.Load(), "an empty URL sends nothing")
}

// ── followAuth ───────────────────────────────────────────────────────────────

// newTokenServer answers /token with tokenJSON and everything else with "me".
func newTokenServer(t *testing.T, tokenJSON string) *helperServer {
	t.Helper()
	return newHelperServer(t, func(w http.ResponseWriter, req helperRequest) {
		if req.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, tokenJSON)
			return
		}
		_, _ = io.WriteString(w, "me")
	})
}

func TestHTTPHelper_FollowAuth_ClientCredentials(t *testing.T) {
	srv := newTokenServer(t, `{"access_token":"AT-FIXTURE-1","token_type":"Bearer","expires_in":3600}`)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `
var sess = vigolium.http.followAuth({
  type: "oauth2_client_credentials",
  token_url: BASE + "/token",
  client_id: "cid",
  client_secret: "FAKE-SECRET-0001",
  scope: "read"
});
var me = sess.get(BASE + "/me");
JSON.stringify({access_token: sess.access_token, token_type: sess.token_type, expires_in: sess.expires_in, me_status: me.status});`)
	assert.JSONEq(t, `{"access_token":"AT-FIXTURE-1","token_type":"Bearer","expires_in":3600,"me_status":200}`, got)

	reqs := srv.requests()
	require.Len(t, reqs, 2, "one token request, one request through the session")

	token := reqs[0]
	assert.Equal(t, http.MethodPost, token.Method)
	assert.Equal(t, "/token", token.Path)
	assert.Equal(t, "application/x-www-form-urlencoded", token.Header.Get("Content-Type"))
	form, err := url.ParseQuery(token.Body)
	require.NoError(t, err, token.Body)
	assert.Equal(t, "client_credentials", form.Get("grant_type"))
	assert.Equal(t, "cid", form.Get("client_id"))
	assert.Equal(t, "FAKE-SECRET-0001", form.Get("client_secret"))
	assert.Equal(t, "read", form.Get("scope"))

	assert.Equal(t, "/me", reqs[1].Path)
	assert.Equal(t, "Bearer AT-FIXTURE-1", reqs[1].Header.Get("Authorization"))
}

func TestHTTPHelper_FollowAuth_PasswordGrant(t *testing.T) {
	// A lowercase token_type is sent back with its first letter capitalized.
	srv := newTokenServer(t, `{"access_token":"AT-FIXTURE-2","token_type":"bearer","refresh_token":"RT-FIXTURE-2"}`)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `
var sess = vigolium.http.followAuth({
  type: "oauth2_password",
  token_url: BASE + "/token",
  client_id: "cid",
  username: "alice",
  password: "FAKE-PASSWORD-0001"
});
sess.get(BASE + "/me");
JSON.stringify({access_token: sess.access_token, token_type: sess.token_type, refresh_token: sess.refresh_token});`)
	assert.JSONEq(t, `{"access_token":"AT-FIXTURE-2","token_type":"Bearer","refresh_token":"RT-FIXTURE-2"}`, got)

	reqs := srv.requests()
	require.Len(t, reqs, 2)

	assert.Equal(t, http.MethodPost, reqs[0].Method)
	assert.Equal(t, "application/x-www-form-urlencoded", reqs[0].Header.Get("Content-Type"))
	form, err := url.ParseQuery(reqs[0].Body)
	require.NoError(t, err, reqs[0].Body)
	assert.Equal(t, "password", form.Get("grant_type"))
	assert.Equal(t, "cid", form.Get("client_id"))
	assert.Equal(t, "alice", form.Get("username"))
	assert.Equal(t, "FAKE-PASSWORD-0001", form.Get("password"))
	assert.False(t, form.Has("client_secret"), "no client_secret was given")

	assert.Equal(t, "Bearer AT-FIXTURE-2", reqs[1].Header.Get("Authorization"))
}

// CHARACTERIZATION: the type definitions declare followAuth as returning
// HttpSession. A token response without access_token, an unknown type and a
// missing token_url each return undefined instead.
func TestHTTPHelper_FollowAuth_FailureReturnsUndefined(t *testing.T) {
	srv := newTokenServer(t, `{"error":"invalid_client"}`)
	vm := helperVM(t, srv)

	v := runJS(t, vm, `vigolium.http.followAuth({type: "oauth2_client_credentials", token_url: BASE + "/token", client_id: "cid", client_secret: "FAKE-SECRET-0001"})`)
	assert.True(t, sobek.IsUndefined(v), "no access_token: got %v", v)
	assert.Equal(t, int32(1), srv.hits.Load(), "the token request was sent")

	v = runJS(t, vm, `vigolium.http.followAuth({type: "saml", token_url: BASE + "/token", client_id: "cid"})`)
	assert.True(t, sobek.IsUndefined(v), "unknown type: got %v", v)

	v = runJS(t, vm, `vigolium.http.followAuth({type: "oauth2_client_credentials", client_id: "cid"})`)
	assert.True(t, sobek.IsUndefined(v), "missing token_url: got %v", v)

	assert.Equal(t, int32(1), srv.hits.Load(), "an unknown type or a missing token_url sends nothing")
}

// ── retry ────────────────────────────────────────────────────────────────────
//
// Every call passes backoff_ms: 5; the default is one second, doubling.

// newFlakyServer answers 503 "busy" to its first failures requests and 200
// "done" after that.
func newFlakyServer(t *testing.T, failures int32) *helperServer {
	t.Helper()
	return newHelperServer(t, func(w http.ResponseWriter, req helperRequest) {
		if req.N <= failures {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "busy")
			return
		}
		_, _ = io.WriteString(w, "done")
	})
}

// alwaysBusy makes newFlakyServer answer 503 to every request.
const alwaysBusy = int32(1 << 30)

func TestHTTPHelper_Retry_RetriesUntilSuccess(t *testing.T) {
	srv := newFlakyServer(t, 2)
	vm := helperVM(t, srv)

	resp := runJS(t, vm, `vigolium.http.retry({method: "GET", url: BASE + "/job"}, {backoff_ms: 5})`).ToObject(vm)
	assert.Equal(t, int64(200), resp.Get("status").ToInteger())
	assert.Equal(t, "done", resp.Get("body").String())
	assert.Equal(t, int32(3), srv.hits.Load(), "two 503s, then the 200")
}

func TestHTTPHelper_Retry_Until(t *testing.T) {
	srv := newHelperServer(t, func(w http.ResponseWriter, req helperRequest) {
		if req.N <= 2 {
			_, _ = io.WriteString(w, "pending")
			return
		}
		_, _ = io.WriteString(w, "ready")
	})
	vm := helperVM(t, srv)

	resp := runJS(t, vm, `vigolium.http.retry({url: BASE + "/job"}, {until: function (r) { return r.body === "ready"; }, backoff_ms: 5})`).ToObject(vm)
	assert.Equal(t, "ready", resp.Get("body").String())
	assert.Equal(t, int32(3), srv.hits.Load(), "two pending answers, then ready")
}

func TestHTTPHelper_Retry_RawStringRequest(t *testing.T) {
	srv := newFlakyServer(t, 1)
	vm := helperVM(t, srv)

	resp := runJS(t, vm, `vigolium.http.retry("GET /x HTTP/1.1\r\nHost: " + HOST + "\r\n\r\n", {backoff_ms: 5})`).ToObject(vm)
	assert.Equal(t, int64(200), resp.Get("status").ToInteger())
	assert.Equal(t, "done", resp.Get("body").String())

	reqs := srv.requests()
	require.Len(t, reqs, 2, "one 503, then the 200")
	for _, r := range reqs {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/x", r.Path)
	}
}

func TestHTTPHelper_Retry_RetryOnOverride(t *testing.T) {
	srv := newFlakyServer(t, alwaysBusy)
	vm := helperVM(t, srv)

	// 503 is retried by default; naming only 500 makes it a final answer.
	resp := runJS(t, vm, `vigolium.http.retry({url: BASE + "/job"}, {retry_on: [500], backoff_ms: 5})`).ToObject(vm)
	assert.Equal(t, int64(503), resp.Get("status").ToInteger())
	assert.Equal(t, int32(1), srv.hits.Load(), "503 is not in retry_on, so it is returned at once")
}

// CHARACTERIZATION: the type definitions say retry "returns null if all
// retries are exhausted". It returns a response instead: after the first
// attempt and max_retries retries it sends the request one more time and
// returns whatever that last request got, so max_retries: 2 costs four
// requests.
func TestHTTPHelper_Retry_ExhaustedReturnsLastResponse(t *testing.T) {
	srv := newFlakyServer(t, alwaysBusy)
	vm := helperVM(t, srv)

	v := runJS(t, vm, `vigolium.http.retry({url: BASE + "/job"}, {max_retries: 2, backoff_ms: 5})`)
	require.False(t, sobek.IsNull(v) || sobek.IsUndefined(v), "got %v", v)
	resp := v.ToObject(vm)
	assert.Equal(t, int64(503), resp.Get("status").ToInteger())
	assert.Equal(t, "busy", resp.Get("body").String())
	assert.Equal(t, int32(4), srv.hits.Load(), "1 attempt + 2 retries + 1 final send")
}

func TestHTTPHelper_Retry_NullRequest(t *testing.T) {
	srv := newFlakyServer(t, 0)
	vm := helperVM(t, srv)

	v := runJS(t, vm, `vigolium.http.retry(null)`)
	assert.True(t, sobek.IsNull(v), "got %v", v)
	assert.Zero(t, srv.hits.Load(), "nothing was sent")
}
