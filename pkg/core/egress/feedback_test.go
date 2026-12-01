package egress

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/core/ratelimit"
)

func newAdaptiveHosts(t *testing.T, perHost int, wafAutoArm bool) *ratelimit.HostRateLimiter {
	t.Helper()
	cfg := ratelimit.DefaultHostRateLimiterConfig()
	cfg.MaxPerHost = perHost
	cfg.AcquireTimeout = 5 * time.Second
	cfg.Adaptive = !wafAutoArm
	cfg.WafAutoArm = wafAutoArm
	h := ratelimit.NewHostRateLimiter(cfg)
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func hostOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname()
}

type stubBlocks struct{ marker string }

func (stubBlocks) IsBlockStatus(status int) bool { return status == http.StatusForbidden }
func (s stubBlocks) IsBlock(_ int, _ http.Header, body []byte) bool {
	return strings.Contains(string(body), s.marker)
}

// The plain RoundTripper never reported a response, so a throttling host was
// never backed off on that path; the feedback variant must report a 429.
func TestFeedbackRoundTripperBacksOffOnThrottle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	host := hostOf(t, srv.URL)

	for _, tc := range []struct {
		name     string
		feedback bool
		backoff  bool
	}{
		{"plain round tripper reports nothing", false, false},
		{"feedback round tripper backs off", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hosts := newAdaptiveHosts(t, 20, false)
			g := New(Config{Hosts: hosts})
			rt := g.RoundTripper(nil, LaneNormal)
			if tc.feedback {
				rt = g.FeedbackRoundTripper(nil, LaneNormal, nil)
			}
			resp, err := (&http.Client{Transport: rt}).Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			limit, _ := hosts.CurrentLimit(host)
			if backedOff := limit < 20; backedOff != tc.backoff {
				t.Errorf("limit after a 429 = %d (backed off = %v), want backed off = %v", limit, backedOff, tc.backoff)
			}
		})
	}
}

// A 503 is a throttle only when it names a Retry-After, and the pause it asks
// for is the server's, not the short default: the feedback round tripper has
// to hand the header to the limiter for either to happen.
func TestFeedbackRoundTripperHonoursRetryAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "20")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	hosts := newAdaptiveHosts(t, 20, false)
	g := New(Config{Hosts: hosts})
	resp, err := (&http.Client{Transport: g.FeedbackRoundTripper(nil, LaneNormal, nil)}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if d := time.Until(hosts.PausedUntil(hostOf(t, srv.URL))); d < 15*time.Second || d > 21*time.Second {
		t.Errorf("pause after a 503 with Retry-After: 20 = %v, want between 15s and 21s", d)
	}
}

// A WAF block page arms WAF-auto-arm back-off, and classifying it must leave
// the body intact for the caller.
func TestFeedbackRoundTripperClassifiesBlocksAndKeepsBody(t *testing.T) {
	page := "<html>request blocked by edge " + strings.Repeat("x", 2*blockPeekBytes) + "</html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, page)
	}))
	defer srv.Close()
	host := hostOf(t, srv.URL)

	hosts := newAdaptiveHosts(t, 20, true)
	g := New(Config{Hosts: hosts})
	client := &http.Client{Transport: g.FeedbackRoundTripper(nil, LaneNormal, stubBlocks{marker: "request blocked"})}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != page {
		t.Errorf("body after classification is %d bytes, want the original %d", len(body), len(page))
	}
	if limit, _ := hosts.CurrentLimit(host); limit >= 20 {
		t.Errorf("limit after a classified block = %d, want backed off below 20", limit)
	}
}

// A request the caller cancelled says nothing about the host; a client
// timeout is the host failing to answer and counts as distress.
func TestFeedbackRoundTripperIgnoresCancelled(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	host := hostOf(t, srv.URL)

	hosts := newAdaptiveHosts(t, 20, false)
	g := New(Config{Hosts: hosts})
	client := &http.Client{Transport: g.FeedbackRoundTripper(nil, LaneNormal, nil)}
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := client.Do(req); err == nil {
		t.Fatal("expected the cancellation")
	}
	if limit, _ := hosts.CurrentLimit(host); limit != 20 {
		t.Errorf("limit after a cancelled request = %d, want 20 (not distress)", limit)
	}

	timeoutClient := &http.Client{Transport: g.FeedbackRoundTripper(nil, LaneNormal, nil), Timeout: 50 * time.Millisecond}
	if _, err := timeoutClient.Get(srv.URL); err == nil {
		t.Fatal("expected the client timeout")
	}
	if limit, _ := hosts.CurrentLimit(host); limit >= 20 {
		t.Errorf("limit after a client timeout = %d, want backed off (distress)", limit)
	}
}

// hostBlocks records the host of every block it classifies.
type hostBlocks struct {
	stubBlocks
	seen *[]string
}

func (h hostBlocks) IsHostBlock(host string, status int, header http.Header, body []byte) bool {
	if !h.IsBlock(status, header, body) {
		return false
	}
	*h.seen = append(*h.seen, host)
	return true
}

// A HostBlockClassifier is told the host of each block, even on a gate with no
// host limiter, and the caller still reads the whole body.
func TestFeedbackRoundTripperTellsHostClassifier(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blocked" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "request blocked by edge")
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "application says no")
	}))
	defer srv.Close()

	var seen []string
	g := New(Config{})
	client := &http.Client{Transport: g.FeedbackRoundTripper(nil, LaneNormal, hostBlocks{stubBlocks{marker: "request blocked"}, &seen})}
	for _, path := range []string{"/blocked", "/app"} {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if len(body) == 0 {
			t.Fatalf("%s: body consumed by classification", path)
		}
	}
	if len(seen) != 1 || seen[0] != hostOf(t, srv.URL) {
		t.Fatalf("blocks seen = %v, want one on %s", seen, hostOf(t, srv.URL))
	}
}
