package surface_scoring

import (
	"fmt"
	"math/bits"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
)

// buildResponse assembles a raw HTTP response from a status line, extra headers
// and a body, so each test states exactly the wire bytes it means to test.
func buildResponse(t testing.TB, status int, headers map[string]string, body string) *httpmsg.HttpResponse {
	t.Helper()
	raw := fmt.Sprintf("HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	for k, v := range headers {
		raw += fmt.Sprintf("%s: %s\r\n", k, v)
	}
	raw += fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body)
	return httpmsg.NewHttpResponse([]byte(raw))
}

// buildItem pairs a bare GET for rawURL with the given response.
func buildItem(t testing.TB, rawURL string, status int, headers map[string]string, body string) *httpmsg.HttpRequestResponse {
	t.Helper()
	return buildItemWith(t, reqSpec{rawURL: rawURL}, status, headers, body)
}

// reqSpec describes the request half when a test needs more than a bare GET.
type reqSpec struct {
	method  string
	rawURL  string
	headers map[string]string
	body    string
}

// buildItemWith pairs an arbitrary request with an arbitrary response.
func buildItemWith(t testing.TB, rs reqSpec, status int, respHeaders map[string]string, respBody string) *httpmsg.HttpRequestResponse {
	t.Helper()
	u, err := url.Parse(rs.rawURL)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", rs.rawURL, err)
	}
	secure := u.Scheme == "https"
	port := 80
	if secure {
		port = 443
	}
	if p := u.Port(); p != "" {
		if parsed, convErr := strconv.Atoi(p); convErr == nil {
			port = parsed
		}
	}
	method := rs.method
	if method == "" {
		method = "GET"
	}
	raw := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\n", method, u.RequestURI(), u.Host)
	for k, v := range rs.headers {
		raw += fmt.Sprintf("%s: %s\r\n", k, v)
	}
	if rs.body != "" {
		raw += fmt.Sprintf("Content-Length: %d\r\n", len(rs.body))
	}
	raw += "\r\n" + rs.body

	req := httpmsg.NewHttpRequestWithService(
		httpmsg.NewServiceSecure(u.Hostname(), port, secure),
		[]byte(raw),
	)
	return httpmsg.NewHttpRequestResponse(req, buildResponse(t, status, respHeaders, respBody))
}

// has reports whether the record's signals include want.
func has(item *httpmsg.HttpRequestResponse, want Signal) bool {
	return RecordSignals(item, nil)&want != 0
}

// respHas is has for a bare GET that got resp.
func respHas(t *testing.T, resp *httpmsg.HttpResponse, want Signal) bool {
	t.Helper()
	return has(httpmsg.NewHttpRequestResponse(buildItem(t, "https://example.com/x", 200, nil, "").Request(), resp), want)
}

func TestSignalScore(t *testing.T) {
	tests := []struct {
		name    string
		signals Signal
		want    int
	}{
		{"none", 0, 0},
		{"one", SignalJSON, 10},
		{"sum", SignalJSON | SignalResponsive | SignalTechStack | SignalHasInput, 51},
		{"clamped", SignalDebugError | SignalSensitiveFile, maxScore},
		{"sink caps", SignalResponsive | SignalAdvertisedInput | SignalParked, 3},
		{"sink with input", SignalHasInput | SignalResponsive | SignalNotFound, 20},
		{"a finding lifts the sink", SignalDebugError | SignalNotFound, 55},
		{"nothing lifts an edge block", SignalConsole | SignalEdgeBlock, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.signals.Score(); got != tt.want {
				t.Errorf("Score() = %d, want %d", got, tt.want)
			}
		})
	}
}

// TestTablesCoverEverySignal holds the const block and the two tables together:
// a signal in neither would be computed, stored nowhere and explain nothing.
func TestTablesCoverEverySignal(t *testing.T) {
	var seen Signal
	names := map[string]bool{}
	row := func(bit Signal, reason string) {
		if bits.OnesCount64(uint64(bit)) != 1 || seen&bit != 0 {
			t.Errorf("%s: bit %b is not one signal listed once", reason, bit)
		}
		if reason == "" || names[reason] {
			t.Errorf("reason %q is empty or repeated", reason)
		}
		seen |= bit
		names[reason] = true
	}
	for i, r := range signalTable {
		row(r.bit, r.reason)
		if r.points <= 0 || i > 0 && r.points > signalTable[i-1].points {
			t.Errorf("%s: points must be positive and in descending order", r.reason)
		}
	}
	var sinks Signal
	for i, r := range sinkTable {
		row(r.bit, r.reason)
		sinks |= r.bit
		if r.cap > r.inputCap || i > 0 && r.cap < sinkTable[i-1].cap {
			t.Errorf("%s: caps must be ascending and at most the input cap", r.reason)
		}
	}
	if seen != allSignalBits {
		t.Errorf("signals with no row: %b", allSignalBits&^seen)
	}
	if sinks != anySink {
		t.Errorf("anySink and sinkTable disagree on %b", sinks^anySink)
	}
}

// TestInputOutweighsPageShape is the property a full scan's order rests on: an
// endpoint that takes input is ahead of any page that has only an ordinary
// page's signals.
func TestInputOutweighsPageShape(t *testing.T) {
	shape := SignalResponsive | SignalRichHTML | SignalAdvertisedInput | SignalDynamic | SignalAuthBearing | SignalSPA
	if with, without := (SignalHasInput | SignalResponsive).Score(), shape.Score(); with <= without {
		t.Errorf("input scores %d, a page with every ordinary signal %d", with, without)
	}
}

// TestTechStackNeverLowers: the flush adds the host's stack to an ingest score
// and must not move a record down.
func TestTechStackNeverLowers(t *testing.T) {
	for _, a := range archetypes {
		s := RecordSignals(a.item(t), nil)
		if (s | SignalTechStack).Score() < s.Score() {
			t.Errorf("%s: the tech signal lowered the score", a.name)
		}
	}
}

func TestReasons(t *testing.T) {
	got := strings.Join((SignalResponsive | SignalParked | SignalRichHTML).Reasons(), " ")
	if want := "parked answers links-or-inputs"; got != want {
		t.Errorf("Reasons() = %q, want %q", got, want)
	}
	// A sink that caps nothing is not a reason.
	got = strings.Join((SignalDebugError | SignalNotFound | SignalResponsive).Reasons(), " ")
	if want := "debug-error answers"; got != want {
		t.Errorf("Reasons() = %q, want %q", got, want)
	}
	if Signal(0).Reasons() != nil {
		t.Error("Reasons() of no signals is not nil")
	}
}

func TestIsRichHTML(t *testing.T) {
	nav := "<html><body>"
	for i := 0; i < richHTMLMinAnchors; i++ {
		nav += fmt.Sprintf(`<a href="/p%d">p</a>`, i)
	}
	nav += "</body></html>"

	tests := []struct {
		name string
		body string
		want bool
	}{
		{"empty", "", false},
		{"form input", `<html><body><form><input name="q"></form></body></html>`, true},
		{"textarea", "<html><body><textarea></textarea></body></html>", true},
		{"select", "<html><body><select><option>a</option></select></body></html>", true},
		{"enough anchors", nav, true},
		{"too few anchors", `<html><body><a href="/">home</a></body></html>`, false},
		// A non-document body reaching here (mislabeled Content-Type) must not be
		// judged on substring counts that mean nothing outside markup.
		{"json mislabeled as html", `{"a":"<a ","b":"<a ","c":"<a ","d":"<a ","e":"<a "}`, false},
		{"bare spa shell", `<html><body><div id="root"></div></body></html>`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := respHas(t, buildResponse(t, 200, map[string]string{"Content-Type": "text/html"}, tt.body), SignalRichHTML); got != tt.want {
				t.Errorf("signal = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsStateChanging(t *testing.T) {
	tests := map[string]bool{
		"GET": false, "HEAD": false, "get": false,
		"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
		"post": true, " put ": true,
	}
	for method, want := range tests {
		if got := isStateChanging(method); got != want {
			t.Errorf("isStateChanging(%q) = %v, want %v", method, got, want)
		}
	}
}

func TestHasLegacyHandlerExtension(t *testing.T) {
	tests := map[string]bool{
		"/index.php":         true,
		"/login.jsp":         true,
		"/submit.do":         true,
		"/Account/Edit.aspx": true,
		"/cgi-bin/test.cgi":  true,
		"/legacy.cfm":        true,
		"/x.phtml":           true,
		"/UPPER.PHP":         true,
		"/index.php/users/1": true, // PATH_INFO routing is the legacy shape
		"/api/v1/users":      false,
		"/":                  false,
		"/static/app.js":     false,
		"/data.json":         false,
		"/page.html":         false,
		"/report.pdf":        false,
		"/philosophy":        false, // must not match on a ".ph" prefix
		"/deleted":           false, // must not match ".do" inside a word
	}
	for path, want := range tests {
		if got := hasLegacyHandlerExtension(path); got != want {
			t.Errorf("hasLegacyHandlerExtension(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestIsResponsive(t *testing.T) {
	javaTrace := "at com.example.Svc.run(Svc.java:42)\nat com.example.Main.go(Main.java:7)\n"

	tests := []struct {
		name    string
		status  int
		headers map[string]string
		body    string
		want    bool
	}{
		{"200 with body", 200, nil, "hello", true},
		{"302 redirect", 302, map[string]string{"Location": "/next"}, "moved", true},
		{"200 empty body", 200, nil, "", false},
		{"404", 404, nil, "not found", false},
		{"500 without trace", 500, nil, "boom", false},
		// A verbose error is the application talking — the most interesting thing
		// a target can do — so it must not score as a dead end.
		{"500 with java stack trace", 500, nil, javaTrace, true},
		{"404 with java stack trace", 404, nil, javaTrace, true},
		// The edge is talking, not the application. A trace in a blocked body
		// (a block page quoting one) must not rescue it.
		{"cloudflare 403", 403, map[string]string{"Server": "cloudflare"}, "blocked", false},
		{"cloudflare block page with trace", 403, map[string]string{"Server": "cloudflare"}, "<div id=\"cf-error-details\">" + javaTrace, false},
		// Cloudflare names itself on every response it proxies: a 403 whose body
		// is the application's own stack trace is the application talking.
		{"app 403 with trace behind cloudflare", 403, map[string]string{"Server": "cloudflare"}, javaTrace, true},
		{"app 500 with trace behind akamai", 500, map[string]string{"Server": "AkamaiGHost"}, javaTrace, true},
		{"akamai block page with trace", 403, map[string]string{"Server": "AkamaiGHost"}, "errors.edgesuite.net\n" + javaTrace, false},
		{"challenged 200", 200, map[string]string{"Cf-Mitigated": "challenge"}, "<html>jschl</html>", false},
		{"app 403", 403, nil, "denied", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := buildResponse(t, tt.status, tt.headers, tt.body)
			if got := respHas(t, resp, SignalResponsive); got != tt.want {
				t.Errorf("signal = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestHasClientInputExcludesPathPositions is a regression guard. An
// insertion-point analysis synthesizes path folder and filename positions from
// the path itself, so every URL with a segment has them — counting them made
// SignalHasInput fire on 100% of records, which adds a constant to every score
// and changes no ordering.
func TestHasClientInputExcludesPathPositions(t *testing.T) {
	tests := []struct {
		name string
		rs   reqSpec
		want bool
	}{
		{"bare GET on a path", reqSpec{rawURL: "https://example.com/users/profile"}, false},
		{"GET with query param", reqSpec{rawURL: "https://example.com/users?id=1"}, true},
		{
			"POST with form body",
			reqSpec{method: "POST", rawURL: "https://example.com/login",
				headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
				body:    "user=admin&pass=x"},
			true,
		},
		{
			"POST with JSON body",
			reqSpec{method: "POST", rawURL: "https://example.com/api",
				headers: map[string]string{"Content-Type": "application/json"},
				body:    `{"id":1}`},
			true,
		},
		// Headers and cookies are on every request; counting them would make the
		// signal universal in the same way path positions did.
		{
			"cookies only",
			reqSpec{rawURL: "https://example.com/dash",
				headers: map[string]string{"Cookie": "session=abc"}},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item := buildItemWith(t, tt.rs, 200, map[string]string{"Content-Type": "text/html"}, "<html><body>x</body></html>")
			if got := has(item, SignalHasInput); got != tt.want {
				t.Errorf("signal = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsAuthBearing(t *testing.T) {
	tests := []struct {
		name        string
		reqHeaders  map[string]string
		respHeaders map[string]string
		want        bool
	}{
		{"nothing", nil, nil, false},
		{"authorization header", map[string]string{"Authorization": "Bearer x"}, nil, true},
		{"request session cookie", map[string]string{"Cookie": "session=abc"}, nil, true},
		{"request framework session cookie", map[string]string{"Cookie": "PHPSESSID=abc"}, nil, true},
		{"response set-cookie", nil, map[string]string{"Set-Cookie": "session=abc; Path=/"}, true},
		// The regression this signal's tightening exists for. A CDN sets __cf_bm
		// and an analytics tag sets _ga on responses with no session behind them,
		// so crediting any cookie marked most of a CDN-fronted corpus as
		// authenticated - a constant that changes no ordering.
		{"cloudflare bot cookie only", nil, map[string]string{"Set-Cookie": "__cf_bm=abc; Path=/"}, false},
		{"analytics cookie only", map[string]string{"Cookie": "_ga=GA1.2.3; _gid=x"}, nil, false},
		{"load balancer cookie only", nil, map[string]string{"Set-Cookie": "AWSALB=abc; Path=/"}, false},
		// A session alongside the noise still counts.
		{"analytics plus session", map[string]string{"Cookie": "_ga=GA1.2.3; JSESSIONID=abc"}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item := buildItemWith(t, reqSpec{rawURL: "https://example.com/x", headers: tt.reqHeaders},
				200, tt.respHeaders, "body")
			if got := has(item, SignalAuthBearing); got != tt.want {
				t.Errorf("signal = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAdvertisesMutatingMethod(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{"nothing", nil, false},
		{"allow read only", map[string]string{"Allow": "GET, HEAD, OPTIONS"}, false},
		{"allow post", map[string]string{"Allow": "GET, POST, OPTIONS"}, true},
		{"cors methods", map[string]string{"Access-Control-Allow-Methods": "GET,DELETE"}, true},
		{"lowercase", map[string]string{"Allow": "get,patch"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := buildResponse(t, 200, tt.headers, "x")
			if got := respHas(t, resp, SignalAdvertisedInput); got != tt.want {
				t.Errorf("signal = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsNonStandardPort(t *testing.T) {
	tests := map[string]bool{
		"https://example.com/":          false,
		"http://example.com/":           false,
		"https://example.com:443/":      false,
		"http://example.com:80/":        false,
		"https://example.com:8443/":     true,
		"http://example.com:8080/":      true,
		"http://example.com:3000/admin": true,
	}
	for rawURL, want := range tests {
		t.Run(rawURL, func(t *testing.T) {
			item := buildItem(t, rawURL, 200, nil, "x")
			if got := isNonStandardPort(item.Request()); got != want {
				t.Errorf("isNonStandardPort(%q) = %v, want %v", rawURL, got, want)
			}
		})
	}
}

func TestIsDynamicOrigin(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		// Positive evidence only: no cache headers is the majority case and must
		// stay neutral, or the signal becomes another near-constant.
		{"no cache headers", nil, false},
		{"public max-age", map[string]string{"Cache-Control": "public, max-age=31536000"}, false},
		{"no-store", map[string]string{"Cache-Control": "no-store"}, true},
		{"private", map[string]string{"Cache-Control": "private, max-age=0"}, true},
		{"vary on cookie", map[string]string{"Vary": "Accept-Encoding, Cookie"}, true},
		{"vary on authorization", map[string]string{"Vary": "Authorization"}, true},
		// A cache hit vetoes: whatever the origin said, what came back is an
		// artifact the edge had lying around.
		{"cache hit vetoes no-store", map[string]string{"Cache-Control": "no-store", "X-Cache": "HIT"}, false},
		{"cf cache hit vetoes private", map[string]string{"Cache-Control": "private", "CF-Cache-Status": "HIT"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := buildResponse(t, 200, tt.headers, "x")
			if got := respHas(t, resp, SignalDynamic); got != tt.want {
				t.Errorf("signal = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestHasPermissiveCORS(t *testing.T) {
	tests := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{"no cors", nil, false},
		{"wildcard", map[string]string{"Access-Control-Allow-Origin": "*"}, true},
		{"null origin", map[string]string{"Access-Control-Allow-Origin": "null"}, true},
		// Ordinary configuration: a named partner origin that cannot read
		// credentialed responses is not attack surface worth a point.
		{
			"specific origin without credentials",
			map[string]string{"Access-Control-Allow-Origin": "https://app.example.com"},
			false,
		},
		{
			"specific origin with credentials",
			map[string]string{
				"Access-Control-Allow-Origin":      "https://app.example.com",
				"Access-Control-Allow-Credentials": "true",
			},
			true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := buildResponse(t, 200, tt.headers, "x")
			if got := respHas(t, resp, SignalPermissiveCORS); got != tt.want {
				t.Errorf("signal = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLeaksInternals(t *testing.T) {
	headerTests := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{"cdn server", map[string]string{"Server": "cloudflare"}, false},
		{"nginx", map[string]string{"Server": "nginx"}, false},
		{"werkzeug dev server", map[string]string{"Server": "Werkzeug/2.3.7 Python/3.11"}, true},
		{"gunicorn", map[string]string{"Server": "gunicorn/21.2.0"}, true},
		{"symfony debug token", map[string]string{"X-Debug-Token": "a1b2c3"}, true},
		{"aspnet version", map[string]string{"X-AspNet-Version": "4.0.30319"}, true},
	}
	for _, tt := range headerTests {
		t.Run("headers/"+tt.name, func(t *testing.T) {
			resp := buildResponse(t, 200, tt.headers, "x")
			if got := respHas(t, resp, SignalLeakedInternals); got != tt.want {
				t.Errorf("signal = %v, want %v", got, tt.want)
			}
		})
	}

	bodyTests := map[string]bool{
		"<html><body>hello</body></html>":         false,
		"//# sourcemappingurl=/static/app.js.map": true,
		// A real autoindex: title plus the file-list structure the shared
		// detector requires.
		`<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><hr><pre><a href="../">../</a><a href="a.txt">a.txt</a></pre><hr></body></html>`: true,
		// A content page merely TITLED like a listing must not fire - the FP guard
		// that modkit.DetectDirectoryListingServer brings and a bare substring
		// match did not.
		"<html><body><h1>Index of our directory listing for /var/www</h1><p>Browse our catalogue.</p></body></html>": false,
	}
	for body, want := range bodyTests {
		t.Run("body/"+body[:min(len(body), 30)], func(t *testing.T) {
			if got := respHas(t, buildResponse(t, 200, nil, body), SignalLeakedInternals|SignalDirListing); got != want {
				t.Errorf("bodyLeaksInternals(%q) = %v, want %v", body, got, want)
			}
		})
	}
}

func TestAPISurface(t *testing.T) {
	headerTests := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{"nothing", nil, false},
		{"ratelimit", map[string]string{"X-RateLimit-Remaining": "99"}, true},
		{"bare ratelimit", map[string]string{"RateLimit-Limit": "100"}, true},
		{"kong gateway", map[string]string{"X-Kong-Upstream-Latency": "3"}, true},
		{"plain html headers", map[string]string{"Content-Type": "text/html"}, false},
	}
	for _, tt := range headerTests {
		t.Run("headers/"+tt.name, func(t *testing.T) {
			resp := buildResponse(t, 200, tt.headers, "x")
			if got := respHas(t, resp, SignalAPISurface); got != tt.want {
				t.Errorf("signal = %v, want %v", got, tt.want)
			}
		})
	}

	pathTests := map[string]bool{
		"/api/v1/users": true,
		"/graphql":      true,
		"/api":          true,
		"/odata/People": true,
		"/":             false,
		"/about":        false,
		// Version segments alone are deliberately not markers: they show up in
		// docs and asset paths often enough to be noise.
		"/v1/docs": false,
	}
	for path, want := range pathTests {
		t.Run("path/"+path, func(t *testing.T) {
			if got := hasAPIPath(path); got != want {
				t.Errorf("hasAPIPath(%q) = %v, want %v", path, got, want)
			}
		})
	}
}

func TestBodyPrefixHasAPIDoc(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{"plain json", `{"items":[]}`, false},
		{"openapi spec", `{"openapi":"3.0.3","info":{"title":"x"}}`, true},
		{"swagger spec", `{"swagger":"2.0","info":{}}`, true},
		// Past the prefix window a spec marker is not looked for, which is the
		// deliberate trade: the JSON path never takes a full lowercase body copy.
		{"marker past the prefix", strings.Repeat(" ", jsonHeadBytes) + `{"openapi":"3.0.3"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := buildResponse(t, 200, map[string]string{"Content-Type": "application/json"}, tt.body)
			if got := respHas(t, resp, SignalAPISurface); got != tt.want {
				t.Errorf("signal = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAuthSurface(t *testing.T) {
	headerTests := []struct {
		name    string
		status  int
		headers map[string]string
		want    bool
	}{
		{"nothing", 200, nil, false},
		{"www-authenticate", 401, map[string]string{"WWW-Authenticate": `Basic realm="x"`}, true},
		{"redirect to login", 302, map[string]string{"Location": "/login?next=/"}, true},
		{"redirect to oauth", 302, map[string]string{"Location": "https://idp.example.com/oauth/authorize?c=1"}, true},
		{"redirect to entra", 302, map[string]string{"Location": "https://login.microsoftonline.com/common"}, true},
		{"ordinary redirect", 302, map[string]string{"Location": "/home"}, false},
	}
	for _, tt := range headerTests {
		t.Run("headers/"+tt.name, func(t *testing.T) {
			resp := buildResponse(t, tt.status, tt.headers, "x")
			if got := respHas(t, resp, SignalAuthSurface); got != tt.want {
				t.Errorf("signal = %v, want %v", got, tt.want)
			}
		})
	}

	bodyTests := map[string]bool{
		`<html><body><input type="password" name="p"></body></html>`: true,
		"<html><body><input type=password></body></html>":            true,
		`<html><body><input type="text" name="q"></body></html>`:     false,
	}
	for body, want := range bodyTests {
		t.Run("body/"+body[:min(len(body), 40)], func(t *testing.T) {
			if got := respHas(t, buildResponse(t, 200, nil, body), SignalAuthSurface); got != want {
				t.Errorf("hasPasswordInput(%q) = %v, want %v", body, got, want)
			}
		})
	}
}

func TestIsUpload(t *testing.T) {
	tests := []struct {
		name       string
		reqHeaders map[string]string
		body       string
		want       bool
	}{
		{"plain", nil, "<html><body>x</body></html>", false},
		{"multipart request", map[string]string{"Content-Type": "multipart/form-data; boundary=xy"}, "", true},
		{"file input in response", nil, `<html><body><input type="file" name="f"></body></html>`, true},
		{"unquoted file input", nil, "<html><body><input type=file></body></html>", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item := buildItemWith(t, reqSpec{rawURL: "https://example.com/x", headers: tt.reqHeaders},
				200, map[string]string{"Content-Type": "text/html"}, tt.body)
			got := has(item, SignalUpload)
			if got != tt.want {
				t.Errorf("upload signal = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestRecordSignalsNeverSetsTechStack locks in the two-phase split: the
// host-scoped signal must not be derivable per record, because under
// ParallelPassive that read races the fingerprint module that populates it.
func TestRecordSignalsNeverSetsTechStack(t *testing.T) {
	item := buildItem(t, "https://example.com/", 200,
		map[string]string{"Content-Type": "text/html"},
		`<html><body><form><input name="q"></form></body></html>`)

	got := recordSignals(item, "example.com", &modkit.ScanContext{})
	if got&SignalTechStack != 0 {
		t.Error("recordSignals set SignalTechStack; it must only be resolved in Flush")
	}
}

func TestRecordSignals(t *testing.T) {
	richHTML := `<html><body><form><input name="q"></form></body></html>`
	spaShell := `<html><body><div id="root"></div><script src="/static/js/main.abc.js"></script></body></html>`

	tests := []struct {
		name      string
		rs        reqSpec
		status    int
		headers   map[string]string
		body      string
		hostClass modkit.ContentClass
		want      Signal
	}{
		{
			// The form in the body is input surface the bare GET did not exercise,
			// which is what SignalHasInput's response half exists to catch.
			name:    "static rich html page",
			rs:      reqSpec{rawURL: "https://example.com/about"},
			status:  200,
			headers: map[string]string{"Content-Type": "text/html; charset=utf-8"},
			body:    richHTML,
			want:    SignalAdvertisedInput | SignalRichHTML | SignalResponsive,
		},
		{
			name:    "json api read",
			rs:      reqSpec{rawURL: "https://example.com/api/items"},
			status:  200,
			headers: map[string]string{"Content-Type": "application/json"},
			body:    `{"items":[]}`,
			want:    SignalJSON | SignalResponsive | SignalAPISurface,
		},
		{
			// An SPA shell is thin HTML: it earns the SPA signal but not the
			// rich-HTML one, and the two are independent rather than exclusive.
			name:    "spa shell is not rich",
			rs:      reqSpec{rawURL: "https://example.com/app"},
			status:  200,
			headers: map[string]string{"Content-Type": "text/html"},
			body:    spaShell,
			want:    SignalSPA | SignalResponsive,
		},
		{
			name: "authenticated json write with input",
			rs: reqSpec{method: "POST", rawURL: "https://example.com/api/users",
				headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer x"},
				body:    `{"name":"a"}`},
			status:  200,
			headers: map[string]string{"Content-Type": "application/json"},
			body:    `{"ok":true}`,
			want: SignalHasInput | SignalStateChanging | SignalAuthBearing |
				SignalJSON | SignalResponsive | SignalAPISurface,
		},
		{
			name:    "legacy php handler with query",
			rs:      reqSpec{rawURL: "https://example.com/view.php?id=3"},
			status:  200,
			headers: map[string]string{"Content-Type": "text/html"},
			body:    richHTML,
			want:    SignalHasInput | SignalAdvertisedInput | SignalLegacyStack | SignalRichHTML | SignalResponsive,
		},
		{
			name: "multipart upload",
			rs: reqSpec{method: "POST", rawURL: "https://example.com/upload.jsp",
				headers: map[string]string{"Content-Type": "multipart/form-data; boundary=xy"},
				body:    "--xy\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhi\r\n--xy--\r\n"},
			status:  200,
			headers: map[string]string{"Content-Type": "text/html"},
			body:    "<html><body>ok</body></html>",
			want:    SignalHasInput | SignalStateChanging | SignalUpload | SignalLegacyStack | SignalResponsive,
		},
		{
			// No Content-Type at all: the host's root class stands in, matching the
			// executor's content-class gate.
			name:      "host class fallback",
			rs:        reqSpec{rawURL: "https://example.com/x"},
			status:    200,
			headers:   nil,
			body:      `{"ok":true}`,
			hostClass: modkit.ContentClassJSON,
			want:      SignalJSON | SignalResponsive,
		},
		{
			// The record's own Content-Type wins over the host hint.
			name:      "record class beats host class",
			rs:        reqSpec{rawURL: "https://example.com/x"},
			status:    200,
			headers:   map[string]string{"Content-Type": "application/json"},
			body:      `{"ok":true}`,
			hostClass: modkit.ContentClassHTML,
			want:      SignalJSON | SignalResponsive,
		},
		{
			name:    "plain server error is only an error page",
			rs:      reqSpec{rawURL: "https://example.com/x"},
			status:  500,
			headers: map[string]string{"Content-Type": "text/html"},
			body:    "<html><body>error</body></html>",
			want:    SignalErrorPage,
		},
		{
			// A protected JSON API still scores its content and auth signals.
			name:    "403 json keeps json and auth signals",
			rs:      reqSpec{rawURL: "https://example.com/api/x", headers: map[string]string{"Cookie": "session=1"}},
			status:  403,
			headers: map[string]string{"Content-Type": "application/json"},
			body:    `{"error":"forbidden"}`,
			want:    SignalAuthBearing | SignalJSON | SignalAPISurface | SignalErrorPage,
		},
		{
			// The host-sweep shape: one bare GET against a root that answers with a
			// login page. The request signals are structurally unreachable
			// on this request (no query, no body, GET, no extension), so the ones
			// that can be read off a single response are what has to carry the
			// ranking.
			name:   "host sweep login page",
			rs:     reqSpec{rawURL: "https://example.com:8443/"},
			status: 200,
			headers: map[string]string{
				"Content-Type":  "text/html",
				"Cache-Control": "no-store",
				"Set-Cookie":    "JSESSIONID=abc; Path=/",
				"Server":        "Jetty(9.4.z)",
			},
			body: `<html><body><form method="post"><input type="password" name="p"></form></body></html>`,
			want: SignalAdvertisedInput | SignalAuthBearing | SignalAuthSurface | SignalNonStandardPort |
				SignalRichHTML | SignalResponsive | SignalDynamic | SignalLeakedInternals,
		},
		{
			// The other end of the same sweep: an edge-cached marketing page. It
			// must not score like the login host above, which is the entire point
			// of the posture signals.
			name:   "host sweep cached brochure page",
			rs:     reqSpec{rawURL: "https://example.com/"},
			status: 200,
			headers: map[string]string{
				"Content-Type":  "text/html",
				"Cache-Control": "public, max-age=3600",
				"X-Cache":       "HIT",
				"Server":        "cloudflare",
				"Set-Cookie":    "__cf_bm=xyz; Path=/",
			},
			body: `<html><body><a href="/a">a</a><a href="/b">b</a></body></html>`,
			want: SignalResponsive,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item := buildItemWith(t, tt.rs, tt.status, tt.headers, tt.body)
			// The host class is now resolved inside recordSignals from the
			// registry, exactly as the executor supplies it in production.
			scanCtx := &modkit.ScanContext{ContentClass: modkit.NewContentClassRegistry()}
			if tt.hostClass != modkit.ContentClassUnknown {
				scanCtx.ContentClass.Set("example.com", tt.hostClass)
			}
			if got := recordSignals(item, "example.com", scanCtx); got != tt.want {
				t.Errorf("recordSignals() = %b, want %b", got, tt.want)
			}
		})
	}
}

func TestRecordSignalsNoResponse(t *testing.T) {
	if got := recordSignals(nil, "example.com", &modkit.ScanContext{}); got != 0 {
		t.Errorf("recordSignals(nil) = %v, want 0", got)
	}
}
