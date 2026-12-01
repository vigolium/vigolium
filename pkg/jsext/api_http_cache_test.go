package jsext

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/grafana/sobek"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Tests for vigolium.http.cache, clearCache, cachedGet and cachedRequest. The
// harness (newHelperServer, helperVM) is in api_http_helpers_test.go.

// newCountingServer answers each request with its arrival number, method and
// path, so a response served from the cache repeats an earlier body.
func newCountingServer(t *testing.T) *helperServer {
	t.Helper()
	return newHelperServer(t, func(w http.ResponseWriter, req helperRequest) {
		_, _ = fmt.Fprintf(w, "hit %d %s %s", req.N, req.Method, req.Path)
	})
}

func TestHTTPHelper_Cache_OffByDefault(t *testing.T) {
	srv := newCountingServer(t)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `
var a = vigolium.http.cachedGet(BASE + "/c");
var b = vigolium.http.cachedGet(BASE + "/c");
JSON.stringify([a.body, b.body]);`)
	assert.JSONEq(t, `["hit 1 GET /c", "hit 2 GET /c"]`, got)
	assert.Equal(t, int32(2), srv.hits.Load(), "nothing is cached until vigolium.http.cache() is called")
}

func TestHTTPHelper_Cache_CachedGet(t *testing.T) {
	srv := newCountingServer(t)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `
vigolium.http.cache();
var a = vigolium.http.cachedGet(BASE + "/c");
var b = vigolium.http.cachedGet(BASE + "/c");
var other = vigolium.http.cachedGet(BASE + "/other");
JSON.stringify({a: a.body, b: b.body, b_status: b.status, same_raw: a.raw === b.raw, other: other.body});`)
	assert.JSONEq(t, `{"a":"hit 1 GET /c","b":"hit 1 GET /c","b_status":200,"same_raw":true,"other":"hit 2 GET /other"}`, got)
	assert.Equal(t, int32(2), srv.hits.Load(), "one request per URL; the repeat came from the cache")
}

func TestHTTPHelper_Cache_ClearCache(t *testing.T) {
	srv := newCountingServer(t)
	vm := helperVM(t, srv)

	// clearCache empties the cache; it stays enabled, so the refetched
	// response is cached again.
	got := jsString(t, vm, `
vigolium.http.cache();
var a = vigolium.http.cachedGet(BASE + "/c");
vigolium.http.clearCache();
var b = vigolium.http.cachedGet(BASE + "/c");
var c = vigolium.http.cachedGet(BASE + "/c");
JSON.stringify([a.body, b.body, c.body]);`)
	assert.JSONEq(t, `["hit 1 GET /c", "hit 2 GET /c", "hit 2 GET /c"]`, got)
	assert.Equal(t, int32(2), srv.hits.Load())
}

func TestHTTPHelper_Cache_TTL(t *testing.T) {
	srv := newCountingServer(t)
	vm := helperVM(t, srv)

	first := jsString(t, vm, `vigolium.http.cache({ttl_ms: 30}); vigolium.http.cachedGet(BASE + "/c").body`)
	time.Sleep(80 * time.Millisecond)
	second := jsString(t, vm, `vigolium.http.cachedGet(BASE + "/c").body`)

	assert.Equal(t, "hit 1 GET /c", first)
	assert.Equal(t, "hit 2 GET /c", second, "the entry expired")
	assert.Equal(t, int32(2), srv.hits.Load())
}

func TestHTTPHelper_Cache_CachedRequestGET(t *testing.T) {
	srv := newCountingServer(t)
	vm := helperVM(t, srv)

	// method defaults to GET.
	got := jsString(t, vm, `
vigolium.http.cache();
var a = vigolium.http.cachedRequest({method: "GET", url: BASE + "/c", headers: {"X-Test": "1"}});
var b = vigolium.http.cachedRequest({url: BASE + "/c", headers: {"X-Test": "1"}});
JSON.stringify([a.body, b.body, b.status]);`)
	assert.JSONEq(t, `["hit 1 GET /c", "hit 1 GET /c", 200]`, got)

	reqs := srv.requests()
	require.Len(t, reqs, 1, "the repeat came from the cache")
	assert.Equal(t, http.MethodGet, reqs[0].Method)
	assert.Equal(t, "1", reqs[0].Header.Get("X-Test"))
}

// CHARACTERIZATION: the type definitions say cachedRequest returns "a cached
// response if available" for any FullRequestOptions. Only GET is cached: a
// request with any other method is sent every time, whatever its body.
func TestHTTPHelper_Cache_CachedRequestPOSTIsNeverCached(t *testing.T) {
	srv := newCountingServer(t)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `
vigolium.http.cache();
var a1 = vigolium.http.cachedRequest({method: "POST", url: BASE + "/c", body: "a"});
var a2 = vigolium.http.cachedRequest({method: "POST", url: BASE + "/c", body: "a"});
var b = vigolium.http.cachedRequest({method: "POST", url: BASE + "/c", body: "b"});
JSON.stringify([a1.body, a2.body, b.body]);`)
	assert.JSONEq(t, `["hit 1 POST /c", "hit 2 POST /c", "hit 3 POST /c"]`, got)

	reqs := srv.requests()
	require.Len(t, reqs, 3, "every POST reached the server")
	assert.Equal(t, []string{"a", "a", "b"}, []string{reqs[0].Body, reqs[1].Body, reqs[2].Body})
}

// CHARACTERIZATION: the type definitions say cached responses are returned
// "for identical request signatures". The cache key is the URL alone, so a
// GET that differs only in its headers is answered with the response cached
// for the first set of headers.
func TestHTTPHelper_Cache_KeyIgnoresHeaders(t *testing.T) {
	srv := newCountingServer(t)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `
vigolium.http.cache();
var admin = vigolium.http.cachedGet(BASE + "/c", {headers: {"X-Role": "admin"}});
var user = vigolium.http.cachedGet(BASE + "/c", {headers: {"X-Role": "user"}});
JSON.stringify([admin.body, user.body]);`)
	assert.JSONEq(t, `["hit 1 GET /c", "hit 1 GET /c"]`, got)

	reqs := srv.requests()
	require.Len(t, reqs, 1, "the second call was served from the cache")
	assert.Equal(t, "admin", reqs[0].Header.Get("X-Role"))
}

// CHARACTERIZATION: the type definitions declare cachedRequest and cachedGet
// as returning HttpResponse. cachedRequest with no argument, and cachedGet
// whose request fails, return undefined.
func TestHTTPHelper_Cache_FailureReturnsUndefined(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close() // nothing listens on the port any more

	vm := newHTTPHelperVM(t)
	require.NoError(t, vm.Set("CLOSED", closedURL))

	v := runJS(t, vm, `vigolium.http.cache(); vigolium.http.cachedRequest()`)
	assert.True(t, sobek.IsUndefined(v), "no argument: got %v", v)

	v = runJS(t, vm, `vigolium.http.cachedGet(CLOSED + "/c")`)
	assert.True(t, sobek.IsUndefined(v), "closed server: got %v", v)
}

func TestHTTPHelper_Cache_IsPerVM(t *testing.T) {
	srv := newCountingServer(t)
	script := `
vigolium.http.cache();
var a = vigolium.http.cachedGet(BASE + "/c");
var b = vigolium.http.cachedGet(BASE + "/c");
JSON.stringify([a.body, b.body]);`

	first := jsString(t, helperVM(t, srv), script)
	second := jsString(t, helperVM(t, srv), script)

	assert.JSONEq(t, `["hit 1 GET /c", "hit 1 GET /c"]`, first)
	assert.JSONEq(t, `["hit 2 GET /c", "hit 2 GET /c"]`, second, "a second VM does not see the first VM's entries")
	assert.Equal(t, int32(2), srv.hits.Load())
}
