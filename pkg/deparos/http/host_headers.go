package http

import (
	nethttp "net/http"
	"strings"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// HostBoundHeadersMiddleware attaches headers to requests whose URL hostname
// is host (case-insensitive, port ignored) and to no other request. It is how
// credentials that belong to one host — a session cookie harvested from it, a
// Host override meant for it — ride on that host's requests without being
// handed to every other in-scope host the crawl reaches.
//
// A header the request already carries is left alone, with two exceptions.
// Cookie is merged, bound cookies first: by the time a request reaches a
// middleware the client's cookie jar has already added its own cookies, and
// both must be sent — once each, so a jar cookie with a bound cookie's name is
// dropped and the bound value wins. Host is applied only when the request has no override of
// its own.
//
// Place it OUTERMOST, so the headers are on every retry of a request. An empty
// host or header set returns next unwrapped.
func HostBoundHeadersMiddleware(host string, headers map[string]string) Middleware {
	host = strings.ToLower(strings.TrimSpace(host))
	bound := make(map[string]string, len(headers))
	for k, v := range headers {
		bound[k] = v
	}
	return func(next nethttp.RoundTripper) nethttp.RoundTripper {
		if host == "" || len(bound) == 0 {
			return next
		}
		return &hostBoundRoundTripper{next: next, host: host, headers: bound}
	}
}

type hostBoundRoundTripper struct {
	next    nethttp.RoundTripper
	host    string
	headers map[string]string
}

// CloseIdleConnections forwards the idle-close to the wrapped transport.
func (h *hostBoundRoundTripper) CloseIdleConnections() { forwardCloseIdle(h.next) }

func (h *hostBoundRoundTripper) RoundTrip(req *nethttp.Request) (*nethttp.Response, error) {
	if req.URL == nil || !strings.EqualFold(req.URL.Hostname(), h.host) {
		return h.next.RoundTrip(req)
	}
	// A RoundTripper must not modify the caller's request.
	out := req.Clone(req.Context())
	for key, value := range h.headers {
		switch {
		case strings.EqualFold(key, "Host"):
			if out.Host == "" || out.Host == out.URL.Host {
				out.Host = value
			}
		case strings.EqualFold(key, "Cookie"):
			// Bound cookies first; a jar cookie of the same name is dropped
			// so the server never sees one cookie twice.
			out.Header.Set("Cookie", httpmsg.MergeCookieHeaders(value, out.Header.Get("Cookie")))
		default:
			if out.Header.Get(key) == "" {
				out.Header.Set(key, value)
			}
		}
	}
	return h.next.RoundTrip(out)
}
