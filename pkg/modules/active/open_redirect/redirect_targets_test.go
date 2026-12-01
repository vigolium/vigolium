package open_redirect

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	httpUtils "github.com/projectdiscovery/utils/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/modules/modtest"
)

// collectTargets runs checkOutput over chain with a callback that keeps scanning
// and returns every redirect target it was handed, in order.
func collectTargets(chain *httpUtils.ResponseChain) []string {
	var targets []string
	checkOutput(chain, func(nextLoc string) bool {
		targets = append(targets, nextLoc)
		return true
	})
	return targets
}

func htmlHeader() http.Header {
	return http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}
}

// A Refresh header is a redirect on its own: the response needs no Location
// header, and the callback gets the URL rather than the raw "0; url=..." value.
func TestCheckOutput_RefreshHeaderWithoutLocation(t *testing.T) {
	t.Parallel()
	header := http.Header{"Refresh": []string{"0; url=https://canary.example/x"}}
	chain := modtest.ResponseChain(t, http.StatusOK, header, "")

	assert.Equal(t, []string{"https://canary.example/x"}, collectTargets(chain))
}

// A <meta> refresh on a 200 response is reported with the target's case intact:
// parameter discovery compares the hostname label against mixed-case names.
func TestCheckOutput_MetaRefresh(t *testing.T) {
	t.Parallel()
	body := `<html><head><meta http-equiv="refresh" content="0;url=https://Canary.example/Path"></head><body></body></html>`
	chain := modtest.ResponseChain(t, http.StatusOK, htmlHeader(), body)

	assert.Equal(t, []string{"https://Canary.example/Path"}, collectTargets(chain))
}

func TestCheckOutput_MetaLocation(t *testing.T) {
	t.Parallel()
	body := `<html><head><meta http-equiv="location" content="URL=https://canary.example/"></head><body></body></html>`
	chain := modtest.ResponseChain(t, http.StatusOK, htmlHeader(), body)

	assert.Equal(t, []string{"https://canary.example/"}, collectTargets(chain))
}

func TestCheckOutput_JSLocationHref(t *testing.T) {
	t.Parallel()
	body := `<html><head><script>window.location.href='https://canary.example/';</script></head><body></body></html>`
	chain := modtest.ResponseChain(t, http.StatusOK, htmlHeader(), body)

	assert.Equal(t, []string{"https://canary.example/"}, collectTargets(chain))
}

// location.replace(...) captures the method name before the URL; the target is
// the URL, never the method.
func TestCheckOutput_JSLocationReplaceUsesURLGroup(t *testing.T) {
	t.Parallel()
	body := `<html><head><script>location.replace("https://canary.example/")</script></head><body></body></html>`
	chain := modtest.ResponseChain(t, http.StatusOK, htmlHeader(), body)

	targets := collectTargets(chain)
	assert.Contains(t, targets, "https://canary.example/")
	assert.NotContains(t, targets, "replace")
}

// The callback returning false stops the scan at once: the Refresh header that
// follows the Location header is never offered.
func TestCheckOutput_StopsWhenCallbackReturnsFalse(t *testing.T) {
	t.Parallel()
	header := http.Header{
		"Location": []string{"https://canary.example/a"},
		"Refresh":  []string{"0; url=https://canary.example/b"},
	}
	chain := modtest.ResponseChain(t, http.StatusOK, header, "")

	var calls []string
	checkOutput(chain, func(nextLoc string) bool {
		calls = append(calls, nextLoc)
		return false
	})

	assert.Equal(t, []string{"https://canary.example/a"}, calls)
}

// Extraction must leave the chain's body in place for later readers. The Location
// header keeps the scan going into the HTML parse, where the body is read.
func TestCheckOutput_DoesNotDrainBody(t *testing.T) {
	t.Parallel()
	body := `<html><head><title>moved</title></head><body><p>The page has moved.</p></body></html>`
	header := htmlHeader()
	header.Set("Location", "https://canary.example/")
	chain := modtest.ResponseChain(t, http.StatusOK, header, body)

	targets := collectTargets(chain)

	assert.Equal(t, []string{"https://canary.example/"}, targets)
	assert.Equal(t, body, chain.BodyString(), "checkOutput must not consume the response body")
}

// Meta and JavaScript redirects only exist in HTML: the same text in a JSON body
// is data, not a redirect.
func TestCheckOutput_NonHTMLBodyIgnored(t *testing.T) {
	t.Parallel()
	header := http.Header{"Content-Type": []string{"application/json"}}
	body := `{"snippet":"<script>location.href='https://canary.example/'</script>"}`
	chain := modtest.ResponseChain(t, http.StatusOK, header, body)

	assert.Empty(t, collectTargets(chain))
}

// A hit is a target a browser treats as another site from any page: at least two
// leading separators after an optional scheme. A same-origin path is not a hit.
func TestDomainRedirectRegex(t *testing.T) {
	t.Parallel()
	re := getDomainRedirectRegex("canary.com")

	tests := []struct {
		target string
		want   bool
	}{
		{"https://canary.com", true},
		{"Https://canary.com", true},
		{`https:\\canary.com`, true},
		{"//canary.com", true},
		{"///canary.com", true},
		{`/\canary.com`, true},
		{`/\/\canary.com`, true},
		{`\\canary.com`, true},
		{"//user@canary.com", true},
		{"https://xxx.canary.com", true},
		{"https://canary.com/p?x=1", true},

		// Zero or one separator: a same-origin relative path.
		{"/canary.com", false},
		{"canary.com", false},
		{`\canary.com`, false},
		// A scheme with fewer than two separators resolves against the page.
		{"https:canary.com", false},
		{"https:/canary.com", false},
		// The domain's dot is a literal dot.
		{"//canaryXcom", false},
		{"/path/canary.com", false},
		{"https://canary.com.evil.org", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%q", tt.target), func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, re.MatchString(tt.target))
		})
	}
}

// scanNextParam drives the real scan method against handler, with a baseline
// request whose `next` parameter looks like a redirect sink.
func scanNextParam(t *testing.T, handler http.HandlerFunc) int {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	client := modtest.Requester(t)
	rr := modtest.Request(t, srv.URL+"/?next=https://images.example.com/logo.png")

	res, err := New().ScanPerRequest(rr, client, &modkit.ScanContext{})
	require.NoError(t, err)
	return len(res)
}

// A 200 page that redirects through a <meta> refresh built from the `next`
// parameter is an open redirect even though it sends no Location header.
func TestScanPerRequest_DetectsMetaRefreshRedirect(t *testing.T) {
	t.Parallel()
	found := scanNextParam(t, func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if next == "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `<html><head><meta http-equiv="refresh" content="0;url=%s"></head><body></body></html>`, html.EscapeString(next))
	})

	assert.NotZero(t, found, "expected an open-redirect finding when a meta refresh echoes the injected host")
}

// A 200 response whose Refresh header carries the `next` parameter is an open
// redirect with no Location header at all.
func TestScanPerRequest_DetectsRefreshHeaderRedirect(t *testing.T) {
	t.Parallel()
	found := scanNextParam(t, func(w http.ResponseWriter, r *http.Request) {
		if next := r.URL.Query().Get("next"); next != "" {
			w.Header().Set("Refresh", "0; url="+next)
		}
		w.WriteHeader(http.StatusOK)
	})

	assert.NotZero(t, found, "expected an open-redirect finding when the Refresh header echoes the injected host")
}

// A 200 page that assigns the `next` parameter to window.location.href is an
// open redirect delivered by script.
func TestScanPerRequest_DetectsJSLocationRedirect(t *testing.T) {
	t.Parallel()
	found := scanNextParam(t, func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		// A value that would break out of the string literal or the script
		// element is answered without redirect markup.
		if next == "" || strings.ContainsAny(next, "'<") {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `<html><head><script>window.location.href='%s';</script></head><body></body></html>`, next)
	})

	assert.NotZero(t, found, "expected an open-redirect finding when a script redirect echoes the injected host")
}

// An application that strips the leading separators and redirects to a path on
// its own origin is fixed: "/bttandfriends.com" is a same-origin path, not a
// redirect to another site.
func TestScanPerRequest_SameOriginSlashTargetNotReported(t *testing.T) {
	t.Parallel()
	found := scanNextParam(t, func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		w.Header().Set("Location", "/"+strings.TrimLeft(next, "/\\"))
		w.WriteHeader(http.StatusFound)
	})

	assert.Zero(t, found, "a same-origin path built from the parameter must not yield an open-redirect finding")
}
