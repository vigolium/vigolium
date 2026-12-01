package jsext

import (
	"io"
	"net/http"
	"testing"

	"github.com/grafana/sobek"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Tests for vigolium.http.sessionPool. The harness (newHelperServer, helperVM)
// is in api_http_helpers_test.go.

// newRoleServer answers with the X-Role header it received.
func newRoleServer(t *testing.T) *helperServer {
	t.Helper()
	return newHelperServer(t, func(w http.ResponseWriter, req helperRequest) {
		_, _ = io.WriteString(w, "role="+req.Header.Get("X-Role"))
	})
}

// rolePoolScript declares a pool of two sessions with a header and one without.
const rolePoolScript = `
var pool = vigolium.http.sessionPool({
  admin: {headers: {"X-Role": "admin"}},
  user: {headers: {"X-Role": "user"}},
  anon: {}
});`

func TestHTTPHelper_SessionPool_NamesGetForEach(t *testing.T) {
	srv := newRoleServer(t)
	vm := helperVM(t, srv)

	got := jsString(t, vm, rolePoolScript+`
var visited = [];
pool.forEach(function (name, session) { visited.push(name + ":" + typeof session.get); });
var resp = pool.get("admin").get(BASE + "/r");
JSON.stringify({names: pool.names(), visited: visited, status: resp.status, body: resp.body});`)
	assert.JSONEq(t, `{
  "names": ["admin", "user", "anon"],
  "visited": ["admin:function", "user:function", "anon:function"],
  "status": 200,
  "body": "role=admin"
}`, got)

	reqs := srv.requests()
	require.Len(t, reqs, 1, "only pool.get(...).get(...) sends a request")
	assert.Equal(t, "/r", reqs[0].Path)
	assert.Equal(t, "admin", reqs[0].Header.Get("X-Role"))
}

func TestHTTPHelper_SessionPool_Broadcast(t *testing.T) {
	srv := newRoleServer(t)
	vm := helperVM(t, srv)

	got := jsString(t, vm, rolePoolScript+`
var out = pool.broadcast({method: "GET", url: BASE + "/r"});
var summary = {};
Object.keys(out).forEach(function (name) {
  var r = out[name];
  summary[name] = {status: r.status, body: r.body, shape: [typeof r.raw, typeof r.headers, typeof r.elapsed_ms]};
});
JSON.stringify(summary);`)
	assert.JSONEq(t, `{
  "admin": {"status": 200, "body": "role=admin", "shape": ["string", "object", "number"]},
  "user":  {"status": 200, "body": "role=user",  "shape": ["string", "object", "number"]},
  "anon":  {"status": 200, "body": "role=",      "shape": ["string", "object", "number"]}
}`, got)

	// One request per session, each with that session's header; none for anon.
	reqs := srv.requests()
	require.Len(t, reqs, 3)
	var roles []string
	for _, r := range reqs {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/r", r.Path)
		roles = append(roles, r.Header.Values("X-Role")...)
	}
	assert.ElementsMatch(t, []string{"admin", "user"}, roles)
}

func TestHTTPHelper_SessionPool_Cookies(t *testing.T) {
	srv := newRoleServer(t)
	vm := helperVM(t, srv)

	status := runJS(t, vm, `
var pool = vigolium.http.sessionPool({c: {cookies: {sid: "COOKIE-FIXTURE-1"}}});
pool.get("c").get(BASE + "/r").status;`)
	assert.Equal(t, int64(200), status.ToInteger())

	reqs := srv.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, "sid=COOKIE-FIXTURE-1", reqs[0].Header.Get("Cookie"))
}

// CHARACTERIZATION: the type definitions declare sessionPool as returning a
// SessionPool. With no argument, or with an empty config map, it returns an
// empty object that has none of get, names, forEach and broadcast.
func TestHTTPHelper_SessionPool_NoConfigsReturnsEmptyObject(t *testing.T) {
	vm := newHTTPHelperVM(t)

	const want = `{"type": "object", "keys": [], "get": "undefined", "names": "undefined"}`

	got := jsString(t, vm, `
var none = vigolium.http.sessionPool();
JSON.stringify({type: typeof none, keys: Object.keys(none), get: typeof none.get, names: typeof none.names});`)
	assert.JSONEq(t, want, got, "sessionPool()")

	got = jsString(t, vm, `
var empty = vigolium.http.sessionPool({});
JSON.stringify({type: typeof empty, keys: Object.keys(empty), get: typeof empty.get, names: typeof empty.names});`)
	assert.JSONEq(t, want, got, "sessionPool({})")
}

// CHARACTERIZATION: the type definitions declare SessionPool.get as returning
// HttpSession. A name that is not in the pool returns undefined.
func TestHTTPHelper_SessionPool_GetMissingName(t *testing.T) {
	srv := newRoleServer(t)
	vm := helperVM(t, srv)

	v := runJS(t, vm, rolePoolScript+`
pool.get("missing");`)
	assert.True(t, sobek.IsUndefined(v), "got %v", v)
	assert.Zero(t, srv.hits.Load(), "building a pool of header sessions sends nothing")
}
