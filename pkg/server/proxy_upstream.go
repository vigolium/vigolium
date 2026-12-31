package server

import (
	"net/http"
	"net/http/httptrace"
	"time"

	"github.com/vigolium/vigolium/pkg/diagnostics"
	"go.uber.org/zap"
)

const (
	proxyMaxIdleConns    = 100
	proxyIdleConnTimeout = 90 * time.Second
)

// proxyIdleBudget is how many idle connections one pool may keep, given the
// open-file limit (0 = unknown). An intercepting proxy has four pools (HTTP and
// HTTPS, wide and narrow), so together they stay within a quarter of the limit
// and leave the rest for live connections and the database.
func proxyIdleBudget(fdLimit uint64) int {
	if fdLimit == 0 {
		return proxyMaxIdleConns
	}
	return int(max(1, min(fdLimit/16, proxyMaxIdleConns)))
}

// proxyUpstream forwards requests to origins over two keep-alive pools.
//
// A proxied browser talks to one origin over many parallel connections. Go keeps
// only 2 idle connections per host by default, so nearly every parallel request
// would re-dial (and redo TLS). wide lets one host use the whole idle budget.
//
// The more idle connections there are, the more often a request is written to
// one the origin is just closing. That is harmless only for a request that can
// be sent again, so wide carries just those; everything else (POST, any body)
// stays on narrow, with Go's default per-host limit.
type proxyUpstream struct {
	wide, narrow *http.Transport
}

// newProxyUpstream builds both pools from newTransport, which must return a new
// transport per call. (Transport.Clone would drop the default HTTP/2 support.)
func newProxyUpstream(newTransport func() *http.Transport) *proxyUpstream {
	fdLimit, _ := diagnostics.OpenFileLimit()
	budget := proxyIdleBudget(fdLimit)
	u := &proxyUpstream{wide: newTransport(), narrow: newTransport()}
	for _, t := range []*http.Transport{u.wide, u.narrow} {
		t.MaxIdleConns = budget
		t.IdleConnTimeout = proxyIdleConnTimeout
	}
	u.wide.MaxIdleConnsPerHost = budget
	return u
}

// RoundTrip implements http.RoundTripper. A request that fails on a reused wide
// connection is sent once more over narrow. It is never sent a third time:
// callers wrap req.Body, which keeps the transport's own replay off, so an origin
// that drops a request on purpose does not see it once per pooled connection.
func (u *proxyUpstream) RoundTrip(req *http.Request) (*http.Response, error) {
	if !resendable(req) {
		return u.narrow.RoundTrip(req)
	}
	var reused bool
	ctx := httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
	})
	resp, err := u.wide.RoundTrip(req.WithContext(ctx))
	if err == nil || !reused || req.Context().Err() != nil {
		return resp, err
	}
	zap.L().Debug("Proxy: reused upstream connection failed, retrying",
		zap.String("url", req.URL.String()), zap.Error(err))
	return u.narrow.RoundTrip(req)
}

// resendable reports whether req is a safe method without a body.
func resendable(req *http.Request) bool {
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return req.ContentLength == 0
	}
	return false
}
