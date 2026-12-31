package harvester

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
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
		// urlscan says how long in a header of its own.
		after := cmp.Or(resp.Header.Get("Retry-After"), resp.Header.Get("X-Rate-Limit-Reset-After"))
		if d, ok := httpmsg.ParseRetryAfter(after, time.Now()); ok {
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
	return &http.Client{
		Timeout:   timeout,
		Transport: newTransport(proxyURL),
	}
}

// connectTimeout bounds connecting, so an unreachable service does not use up the
// time meant for a slow answer.
const connectTimeout = 10 * time.Second

func newTransport(proxyURL string) *http.Transport {
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: connectTimeout}).DialContext,
		TLSHandshakeTimeout: connectTimeout,
		// Go leaves HTTP/2 off when DialContext is set.
		ForceAttemptHTTP2: true,
		IdleConnTimeout:   90 * time.Second,
		// Body mining makes tens of requests to a single archive host per domain.
		// The default idle-connection allowance per host is 2, so most of those
		// would close after use and pay a fresh TCP+TLS handshake on the next
		// wave — inside a phase that runs under a deadline.
		MaxIdleConnsPerHost: 2 * mineConcurrency,
	}
	if proxyURL != "" {
		if parsed, err := url.Parse(proxyURL); err == nil {
			transport.Proxy = http.ProxyURL(parsed)
		}
	}
	return transport
}

// newStreamClient is NewHTTPClient for long answers that are read as they arrive:
// timeout is how long the service may be silent, not how long the answer takes.
func newStreamClient(timeout time.Duration, proxyURL string) *http.Client {
	transport := newTransport(proxyURL)
	transport.ResponseHeaderTimeout = timeout
	return &http.Client{Transport: stallGuard{transport, timeout}}
}

type stallGuard struct {
	next    http.RoundTripper
	timeout time.Duration
}

func (g stallGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(req.Context())
	resp, err := g.next.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel(nil)
		return nil, err
	}
	b := &stallBody{ReadCloser: resp.Body, timeout: g.timeout, ctx: ctx, cancel: cancel}
	b.timer = time.AfterFunc(g.timeout, func() { cancel(errStalled) })
	b.timer.Stop()
	resp.Body = b
	return resp, nil
}

// errStalled is a net.Error, like the timeouts of net/http.
var errStalled error = stalledError{}

type stalledError struct{}

func (stalledError) Error() string   { return "the answer stopped arriving" }
func (stalledError) Timeout() bool   { return true }
func (stalledError) Temporary() bool { return true }

type stallBody struct {
	io.ReadCloser
	timeout time.Duration
	timer   *time.Timer
	ctx     context.Context
	cancel  context.CancelCauseFunc
}

func (b *stallBody) Read(p []byte) (int, error) {
	b.timer.Reset(b.timeout)
	n, err := b.ReadCloser.Read(p)
	b.timer.Stop()
	if err != nil && errors.Is(context.Cause(b.ctx), errStalled) {
		err = errStalled
	}
	return n, err
}

func (b *stallBody) Close() error {
	b.timer.Stop()
	err := b.ReadCloser.Close()
	b.cancel(nil)
	return err
}
