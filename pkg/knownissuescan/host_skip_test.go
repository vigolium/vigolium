package knownissuescan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/vigolium/vigolium/pkg/output"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

var errRefused = errors.New("connect: connection refused")

// testHostSkip returns a hostSkip whose clock moves minHostFailureSpan per reading.
func testHostSkip() *hostSkip {
	h := newHostSkip()
	var ticks atomic.Int64
	start := time.Now()
	h.now = func() time.Time { return start.Add(time.Duration(ticks.Add(1)) * minHostFailureSpan) }
	return h
}

func observeWarnings(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.WarnLevel)
	t.Cleanup(zap.ReplaceGlobals(zap.New(core)))
	return logs
}

func TestHostSkipNeedsAnUnbrokenStreak(t *testing.T) {
	logs := observeWarnings(t)
	h := testHostSkip()
	const target = "http://a.example/x"
	fail := func(n int) {
		for range n {
			h.record(target, errRefused)
		}
	}

	fail(maxHostFailures - 1)
	if h.skip("a.example:80") {
		t.Fatal("skipped before the limit")
	}
	h.record(target, nil)
	fail(maxHostFailures - 1)
	if h.skip("a.example:80") {
		t.Fatal("an answer must end the streak")
	}
	fail(1)
	if !h.skip("a.example:80") {
		t.Fatalf("not skipped after %d failures in a row", maxHostFailures)
	}
	if h.skip("a.example:8080") || h.skip("b.example:80") {
		t.Fatal("another service was skipped")
	}
	h.skip("a.example:80")
	if got := logs.FilterMessageSnippet("host stopped answering").Len(); got != 1 {
		t.Fatalf("%d warnings, want exactly 1", got)
	}
	// An answer still in flight when the host was given up brings it back.
	h.record(target, nil)
	if h.skip("a.example:80") {
		t.Fatal("still skipped after an answer")
	}
}

func TestHostSkipToleratesAQuickRestart(t *testing.T) {
	h := newHostSkip()
	now := time.Now()
	h.now = func() time.Time { return now }
	for range 10 * maxHostFailures {
		h.record("http://a.example/", errRefused)
	}
	now = now.Add(minHostFailureSpan - time.Second)
	if h.skip("a.example:80") {
		t.Fatal("skipped a host that was down for less than minHostFailureSpan")
	}
	now = now.Add(time.Second)
	if !h.skip("a.example:80") {
		t.Fatal("not skipped after minHostFailureSpan")
	}
}

func TestHostSkipChargesTheHostThatFailed(t *testing.T) {
	h := testHostSkip()
	redirected := &url.Error{Op: "Get", URL: "https://gone.example/", Err: errRefused}
	for range 2 * maxHostFailures {
		h.record("http://a.example/", redirected)
		h.record("http://third.example/", errRefused)
	}
	if h.skip("a.example:80") {
		t.Fatal("the target was charged with another host's failures")
	}
	if !h.skip("gone.example:443") || !h.skip("third.example:80") {
		t.Fatal("the failing hosts were not charged")
	}
}

func TestIsHostFailure(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{errors.New("no address found for host"), true},
		{errRefused, true},
		{fmt.Errorf("GET http://a/ giving up after 2 attempts: %w", errkit.New("connection refused")), true},
		{errors.New("read: connection reset by peer"), true},
		{errors.New("dial tcp: i/o timeout"), true},
		{fmt.Errorf("Get: %w", context.DeadlineExceeded), true},
		{fmt.Errorf("Get: %w", context.Canceled), false},
		{errors.New("malformed HTTP response"), false},
		{errors.New("stopped after 10 redirects"), false},
	} {
		if got := isHostFailure(tc.err); got != tc.want {
			t.Errorf("isHostFailure(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// The writer keys hosts by request URL, the cache by nuclei's target: both must
// name a host the same way or a dead one is never skipped.
func TestHostPortMatchesNucleiTargets(t *testing.T) {
	for _, target := range []string{
		"http://a.example", "https://a.example/dir/", "http://A.example:8080/x",
		"http://127.0.0.1:80", "https://[::1]/", "http://[::1]:8080/a",
	} {
		h := testHostSkip()
		for range maxHostFailures {
			h.record(target, errRefused)
		}
		if !(hostSkipCache{h}).Check("http", contextargs.NewWithInput(t.Context(), target)) {
			t.Errorf("%s: failures recorded under a different key (%v)", target, h.streaks)
		}
	}
}

func TestHostSkipConcurrent(t *testing.T) {
	h := testHostSkip()
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for j := range 200 {
				u := fmt.Sprintf("http://h%d.example/", j%3)
				if j%3 == 0 || i%2 == 0 {
					h.record(u, errRefused)
				} else {
					h.record(u, nil)
				}
				h.skip(fmt.Sprintf("h%d.example:80", j%3))
			}
		})
	}
	wg.Wait()
	if !h.skip("h0.example:80") {
		t.Fatal("the host that only failed is not skipped")
	}
}

func TestQueueBounds(t *testing.T) {
	for _, tc := range []struct{ targets, conc, rate, hosts, payloads int }{
		{1, 50, 20, 1, 20},
		{18, 50, 20, 18, 1},
		{100, 50, 20, 20, 1},
		{100, 5, 20, 5, 4},
		{100, 50, 5, 5, 1},
		{100, 50, 1, 1, 1},
		{100, 50, 1000, 50, 20},
		{1, 50, 1000, 1, 25},
		{0, 0, 0, 1, 1},
	} {
		hosts, payloads := queueBounds(tc.targets, tc.conc, tc.rate)
		if hosts != tc.hosts || payloads != tc.payloads {
			t.Errorf("queueBounds(%d, %d, %d) = %d, %d, want %d, %d",
				tc.targets, tc.conc, tc.rate, hosts, payloads, tc.hosts, tc.payloads)
		}
		if waiting := templateConcurrency * hosts * payloads; waiting > max(tc.rate*rateQueueSeconds, templateConcurrency) {
			t.Errorf("rate %d: %d requests can wait, more than %ds of it", tc.rate, waiting, rateQueueSeconds)
		}
	}
}

// Every template must reach a live target although other templates, and the
// target's own redirect, run into a name that does not resolve.
func TestRunKeepsLiveTargetWhenAnotherNameIsGone(t *testing.T) {
	const gone = "http://gone.invalid" // reserved: never resolves
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/away") {
			http.Redirect(w, r, gone, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("planted"))
	}))
	defer site.Close()

	dir := t.TempDir()
	write := func(id, target string) {
		body := fmt.Sprintf(`id: %s
info: {name: %s, author: t, severity: high}
http:
  - method: GET
    path: ["%s"]
    redirects: true
    matchers: [{type: word, words: [planted]}]
`, id, id, target)
		if err := os.WriteFile(filepath.Join(dir, id+".yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const planted = 60
	for i := range planted {
		write(fmt.Sprintf("plant-%02d", i), fmt.Sprintf("{{BaseURL}}/plant%d", i))
	}
	for i := range 5 {
		write(fmt.Sprintf("away-%d", i), fmt.Sprintf("{{BaseURL}}/away%d", i))
		write(fmt.Sprintf("third-%d", i), fmt.Sprintf("%s/%d", gone, i))
	}

	var mu sync.Mutex
	found := map[string]bool{}
	err := Run(t.Context(), Config{
		Targets: []string{site.URL}, TemplatesDir: dir, RateLimit: 500, Timeout: time.Minute,
		OnResult: func(r *output.ResultEvent) { mu.Lock(); found[r.ModuleID] = true; mu.Unlock() },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != planted {
		t.Fatalf("%d of %d planted findings reported", len(found), planted)
	}
}
