package http

import (
	"context"
	nethttp "net/http"
	"testing"
)

// recordingRT stands in for the rest of the chain: it keeps the request it was
// handed and answers without touching the network.
type recordingRT struct{ got *nethttp.Request }

func (r *recordingRT) RoundTrip(req *nethttp.Request) (*nethttp.Response, error) {
	r.got = req
	return &nethttp.Response{StatusCode: 200, Header: make(nethttp.Header), Body: nethttp.NoBody, Request: req}, nil
}

// hostBoundRequest builds a fresh GET for rawURL.
func hostBoundRequest(t *testing.T, rawURL string) *nethttp.Request {
	t.Helper()
	req, err := nethttp.NewRequestWithContext(context.Background(), "GET", rawURL, nil)
	if err != nil {
		t.Fatalf("build request for %s: %v", rawURL, err)
	}
	return req
}

// sendHostBound sends req through the middleware bound to host with headers and
// returns the request the next round tripper saw.
func sendHostBound(t *testing.T, host string, headers map[string]string, req *nethttp.Request) *nethttp.Request {
	t.Helper()
	next := &recordingRT{}
	resp, err := HostBoundHeadersMiddleware(host, headers)(next).RoundTrip(req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	_ = resp.Body.Close()
	if next.got == nil {
		t.Fatal("the request never reached the next round tripper")
	}
	return next.got
}

func TestHostBoundHeadersMiddleware(t *testing.T) {
	const (
		startHost  = "app.example.test"
		startURL   = "https://app.example.test/x"
		siblingURL = "https://cdn.example.test/x"
	)
	cookie := map[string]string{"Cookie": "sid=1"}
	hostOverride := map[string]string{"Host": "internal.test"}

	t.Run("start host gets the cookie", func(t *testing.T) {
		got := sendHostBound(t, startHost, cookie, hostBoundRequest(t, startURL))
		if c := got.Header.Get("Cookie"); c != "sid=1" {
			t.Fatalf("Cookie on the start host = %q, want %q", c, "sid=1")
		}
	})

	// The regression this middleware exists for: a session harvested from one
	// host must not be handed to a sibling the crawl happens to reach.
	t.Run("sibling does not", func(t *testing.T) {
		req := hostBoundRequest(t, siblingURL)
		got := sendHostBound(t, startHost, cookie, req)
		if c := got.Header.Get("Cookie"); c != "" {
			t.Fatalf("a sibling host was sent Cookie %q, want none", c)
		}
		// Nothing to add means nothing to clone: the request passes through as is.
		if got != req {
			t.Fatal("a request for another host must reach next untouched, as the same request")
		}
	})

	t.Run("port and case ignored", func(t *testing.T) {
		got := sendHostBound(t, "App.Example.Test", cookie, hostBoundRequest(t, "https://app.example.test:8443/x"))
		if c := got.Header.Get("Cookie"); c != "sid=1" {
			t.Fatalf("Cookie = %q, want %q: the binding must ignore port and letter case", c, "sid=1")
		}
	})

	// The client's cookie jar adds its cookies before any middleware runs, so
	// the bound cookie has to join them rather than replace them.
	t.Run("jar cookies are kept", func(t *testing.T) {
		req := hostBoundRequest(t, startURL)
		req.Header.Set("Cookie", "jar=2")
		got := sendHostBound(t, startHost, cookie, req)
		if c := got.Header.Get("Cookie"); c != "sid=1; jar=2" {
			t.Fatalf("Cookie = %q, want %q (bound cookies first, jar cookies kept)", c, "sid=1; jar=2")
		}
	})

	// A cookie both bound and already in the jar is sent once, with the bound
	// value; the jar's other cookies still follow.
	t.Run("bound cookie in the jar is not sent twice", func(t *testing.T) {
		for _, jar := range []string{"sid=1; jar=2", "sid=stale; jar=2", "jar=2; sid=1"} {
			req := hostBoundRequest(t, startURL)
			req.Header.Set("Cookie", jar)
			got := sendHostBound(t, startHost, cookie, req)
			if c := got.Header.Get("Cookie"); c != "sid=1; jar=2" {
				t.Errorf("jar %q: Cookie = %q, want %q", jar, c, "sid=1; jar=2")
			}
		}
	})

	t.Run("Host override on start host only", func(t *testing.T) {
		got := sendHostBound(t, startHost, hostOverride, hostBoundRequest(t, startURL))
		if got.Host != "internal.test" {
			t.Fatalf("Host on the start host = %q, want %q", got.Host, "internal.test")
		}
		got = sendHostBound(t, startHost, hostOverride, hostBoundRequest(t, siblingURL))
		if got.Host != "cdn.example.test" {
			t.Fatalf("Host on a sibling = %q, want its own host %q", got.Host, "cdn.example.test")
		}
	})

	t.Run("request's own Host override wins", func(t *testing.T) {
		req := hostBoundRequest(t, startURL)
		req.Host = "other.test"
		got := sendHostBound(t, startHost, hostOverride, req)
		if got.Host != "other.test" {
			t.Fatalf("Host = %q, want the request's own override %q", got.Host, "other.test")
		}
	})

	t.Run("caller's request is not modified", func(t *testing.T) {
		req := hostBoundRequest(t, startURL)
		got := sendHostBound(t, startHost, cookie, req)
		if c := got.Header.Get("Cookie"); c != "sid=1" {
			t.Fatalf("Cookie next saw = %q, want %q", c, "sid=1")
		}
		if c := req.Header.Get("Cookie"); c != "" {
			t.Fatalf("the caller's request gained Cookie %q; a RoundTripper must not modify it", c)
		}
	})

	t.Run("empty host or headers", func(t *testing.T) {
		next := &recordingRT{}
		if got := HostBoundHeadersMiddleware("", cookie)(next); got != nethttp.RoundTripper(next) {
			t.Fatal("an empty host must not wrap the transport")
		}
		if got := HostBoundHeadersMiddleware(startHost, nil)(next); got != nethttp.RoundTripper(next) {
			t.Fatal("a nil header set must not wrap the transport")
		}
	})
}
