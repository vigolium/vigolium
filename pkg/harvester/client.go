package harvester

import (
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

const (
	retryAttempts = 3
	// retryMaxWait is the longest Retry-After honored; past it the 429 stands.
	retryMaxWait = time.Minute
)

// retryWait is the first wait between attempts; it grows with each. Tests
// shorten it.
var retryWait = 2 * time.Second

// getRetry sends a GET, asking again after a 429 or a server error: one bad
// answer in the middle of paging would lose every later page. The last answer is
// returned whatever its status. A status in final is not asked about again.
func getRetry(client *http.Client, req *http.Request, final ...int) (*http.Response, error) {
	for attempt := 1; ; attempt++ {
		resp, err := client.Do(req)
		if err != nil || attempt == retryAttempts || slices.Contains(final, resp.StatusCode) ||
			(resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < http.StatusInternalServerError) {
			return resp, err
		}
		wait := time.Duration(attempt) * retryWait
		if d, ok := httpmsg.ParseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
			if d > retryMaxWait {
				return resp, nil
			}
			wait = max(wait, d)
		}
		_ = resp.Body.Close()
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(wait):
		}
	}
}

// NewHTTPClient creates an HTTP client with optional proxy support, shared by
// harvester sources.
//
// Unlike scanner traffic — which deliberately tolerates broken/self-signed certs
// because targets often have them (see pkg/http) — harvester sources only query
// trusted third-party OSINT APIs (VirusTotal, urlscan.io, AlienVault OTX, Common
// Crawl, the Wayback Machine). So this client verifies TLS certificates using
// Go's secure default (no InsecureSkipVerify). Verification protects the API keys
// some sources put in the request (e.g. the VirusTotal apikey query parameter)
// and the integrity of harvested data against a man-in-the-middle.
func NewHTTPClient(timeout time.Duration, proxyURL string) *http.Client {
	transport := &http.Transport{
		// Body mining makes tens of requests to a single archive host per domain.
		// The default idle-connection allowance per host is 2, so most of those
		// would close after use and pay a fresh TCP+TLS handshake on the next
		// wave — inside a phase that runs under a deadline.
		MaxIdleConnsPerHost: mineConcurrency,
	}
	if proxyURL != "" {
		if parsed, err := url.Parse(proxyURL); err == nil {
			transport.Proxy = http.ProxyURL(parsed)
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
}
