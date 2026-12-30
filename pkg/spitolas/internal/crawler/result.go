package crawler

import (
	"net/http"
	"time"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/config"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/fragment"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/state"
)

// Result holds the complete crawl result.
type Result struct {
	Config    *config.Config
	Graph     *state.Graph
	Stats     Stats
	Fragments fragment.FragmentStats
	Session   *CrawlSession

	// HarvestedCookies is the browser's cookie jar at end of crawl (including any
	// WAF/bot clearance cookies the real browser earned). BrowserUserAgent is the
	// UA the browser presented. Both are carried forward so later scan phases can
	// inherit the cleared session. Empty when harvesting was unavailable.
	HarvestedCookies []*http.Cookie
	BrowserUserAgent string

	// HarvestedAuthorization is a JWT/Bearer token read from the app's client
	// storage after a confirmed default-credential login (bare, no "Bearer "
	// prefix). Token-based SPAs send it as an Authorization header rather than a
	// cookie, so it is carried forward separately. Empty when no login succeeded.
	HarvestedAuthorization string

	// DOMXssFindings holds browser-confirmed DOM-based XSS on reflected client
	// routes discovered during the crawl. The runner emits these as findings.
	DOMXssFindings []DOMXssFinding
}

// StateCount returns the number of states.
func (r *Result) StateCount() int {
	return r.Graph.StateCount()
}

// EdgeCount returns the number of edges.
func (r *Result) EdgeCount() int {
	return r.Graph.EdgeCount()
}

// Duration returns the crawl duration.
func (r *Result) Duration() time.Duration {
	return r.Stats.EndTime.Sub(r.Stats.StartTime)
}

// GetIndexState returns the index state.
func (r *Result) GetIndexState() *state.State {
	return r.Graph.GetIndexState()
}
