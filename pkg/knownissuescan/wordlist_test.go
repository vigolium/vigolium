package knownissuescan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// site answers a path with a page; every other path gets missing.
type site struct {
	pages   map[string]Page
	missing Page
	moved   string // redirects every path here, PATH being the requested one
	calls   atomic.Int64
}

func (s *site) fetch(_ context.Context, rawURL string) (Page, error) {
	s.calls.Add(1)
	if s.moved != "" {
		return Page{Status: 301, Header: http.Header{"Location": {strings.Replace(s.moved, "PATH", strings.SplitN(rawURL, "/", 4)[3], 1)}}}, nil
	}
	p := "/" + strings.SplitN(strings.TrimPrefix(rawURL, "http://"), "/", 2)[1]
	if page, ok := s.pages[p]; ok {
		return page, nil
	}
	return s.missing, nil
}

func body(status int, b string) Page { return Page{Status: status, Body: []byte(b)} }

func TestMaybeWordPress(t *testing.T) {
	notFound, home := body(404, "nope"), body(200, "<h1>shop</h1>")
	shell := body(200, "<div id=root></div>")
	for name, tc := range map[string]struct {
		target  string
		pages   map[string]Page
		missing Page
		moved   string
		want    bool
	}{
		"plain site":                {pages: map[string]Page{"/": home}, missing: notFound},
		"app shell on every path":   {missing: shell},
		"http moved to https":       {moved: "https://h/PATH"},
		"not found echoes the path": {pages: map[string]Page{"/": home, "/wp-login.php": body(404, "Cannot GET /wp-login.php")}, missing: notFound},

		"homepage references wp-content": {pages: map[string]Page{"/": body(200, `<img src="/wp-content/uploads/a.png">`)}, missing: notFound, want: true},
		"wp-json link header":            {pages: map[string]Page{"/": {Status: 200, Header: http.Header{"Link": {`</wp-json/>; rel="https://api.w.org/"`}}}}, missing: notFound, want: true},
		"homepage hides it":              {pages: map[string]Page{"/": home, "/wp-content/plugins/index.php": body(200, "")}, missing: notFound, want: true},
		"only the login page is left":    {pages: map[string]Page{"/": home, "/wp-login.php": body(200, "log in")}, missing: notFound, want: true},
		"plugin directory forbidden":     {pages: map[string]Page{"/": home, "/wp-content/plugins/index.php": body(403, "")}, missing: notFound, want: true},
		"behind an app shell":            {pages: map[string]Page{"/wp-includes/css/dashicons.min.css": body(200, "@font-face")}, missing: shell, want: true},
		"sub-path install":               {target: "http://h/blog", pages: map[string]Page{"/": home, "/blog/": home, "/blog/wp-login.php": body(200, "log in")}, missing: notFound, want: true},
		"origin above a sub-path":        {pages: map[string]Page{"/": home, "/blog/wp-login.php": body(200, "log in")}, missing: notFound},

		"not-found page names it":     {pages: map[string]Page{"/": home}, missing: body(404, `<link href="/wp-content/themes/a/style.css">`), want: true},
		"redirects 404s, hides login": {pages: map[string]Page{"/": home, "/wp-login.php": notFound}, missing: Page{Status: 302, Header: http.Header{"Location": {"/"}}}, want: true},

		"basic auth wall":         {missing: body(401, ""), want: true},
		"login redirect wall":     {moved: "/login?next=/PATH", want: true},
		"sign-on redirect wall":   {moved: "https://sso.example/start", want: true},
		"everything missing: 403": {pages: map[string]Page{"/": home}, missing: body(403, ""), want: true},
		"challenge, status 202":   {missing: body(202, ""), want: true},
		"server error":            {pages: map[string]Page{"/": home}, missing: body(503, ""), want: true},
		"throttled":               {pages: map[string]Page{"/": home}, missing: body(429, ""), want: true},
		"blocked by waf":          {pages: map[string]Page{"/": home}, missing: Page{Status: 403, Blocked: true}, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.target == "" {
				tc.target = "http://h"
			}
			s := &site{pages: tc.pages, missing: tc.missing, moved: tc.moved}
			if got := maybeWordPress(t.Context(), tc.target, s.fetch); got != tc.want {
				t.Fatalf("maybeWordPress = %v, want %v", got, tc.want)
			}
			if n := s.calls.Load(); n > 9 {
				t.Fatalf("%d requests for one target, want at most 9", n)
			}
		})
	}
	failing := func(context.Context, string) (Page, error) { return Page{}, errors.New("timeout") }
	if !maybeWordPress(t.Context(), "http://h", failing) {
		t.Fatal("a transport error must not skip the wordlists")
	}
}

func wordlistConfig(t *testing.T, s *site) Config {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "http", "fuzzing"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, id := range wordpressWordlistIDs {
		if err := os.WriteFile(filepath.Join(dir, "http", "fuzzing", id+".yaml"), []byte("id: "+id), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return Config{TemplatesDir: dir, GateWordlists: true, RateLimit: 10000, Concurrency: 10, Timeout: time.Minute, Edge: Edge{Fetch: s.fetch}}
}

func TestGateWordlistsPasses(t *testing.T) {
	s := &site{missing: body(404, ""), pages: map[string]Page{
		"/": body(200, "home"), "/blog/": body(200, "blog"), "/shop/": body(200, "shop"),
		"/blog/wp-login.php": body(200, "log in"),
	}}
	cfg := wordlistConfig(t, s)
	var told []WordlistSkip
	cfg.OnWordlistSkip = func(w WordlistSkip) { told = append(told, w) }

	got := gateWordlists(t.Context(), cfg, []scanPass{
		{targets: []string{"http://h"}},
		{targets: []string{"http://h/blog", "http://h/shop"}, excludeIDs: []string{"root-only"}},
		{targets: []string{"http://h/blog"}, excludeIDs: []string{"root-only"}},
	})
	want := []scanPass{
		{targets: []string{"http://h"}, excludeIDs: wordpressWordlistIDs},
		{targets: []string{"http://h/blog", "http://h/shop"}, excludeIDs: append([]string{"root-only"}, wordpressWordlistIDs...)},
		{targets: []string{"http://h/blog"}, onlyIDs: wordpressWordlistIDs},
		{targets: []string{"http://h/blog"}, excludeIDs: []string{"root-only"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("passes = %+v\nwant %+v", got, want)
	}
	if len(told) != 1 || told[0].Skipped != 2 || told[0].Targets != 4 {
		t.Fatalf("skip notice = %+v", told)
	}
}

func TestGateWordlistsLeavesExplicitSelectionAlone(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"switched off":                  func(c *Config) { c.GateWordlists = false },
		"no shared requester":           func(c *Config) { c.Edge.Fetch = nil },
		"tags":                          func(c *Config) { c.Tags = []string{"wordpress"} },
		"templates":                     func(c *Config) { c.Templates = []string{"http/fuzzing/wordpress-plugins-detect.yaml"} },
		"severities without info":       func(c *Config) { c.Severities = []string{"critical", "high"} },
		"tags excluded already":         func(c *Config) { c.ExcludeTags = []string{"dos", "Fuzz"} },
		"templates not in this library": func(c *Config) { c.TemplatesDir = t.TempDir() },
	} {
		t.Run(name, func(t *testing.T) {
			s := &site{missing: body(404, "")}
			cfg := wordlistConfig(t, s)
			change(&cfg)
			in := []scanPass{{targets: []string{"http://h"}}}
			if got := gateWordlists(t.Context(), cfg, in); !reflect.DeepEqual(got, in) {
				t.Fatalf("passes changed: %+v", got)
			}
			if n := s.calls.Load(); n != 0 {
				t.Fatalf("%d check requests sent, want none", n)
			}
		})
	}
}

// TestGateWordlistsStoredEvidence: what the project already stores overrides a
// clean live check, and an unreadable store counts as evidence.
func TestGateWordlistsStoredEvidence(t *testing.T) {
	in := []scanPass{{targets: []string{"http://h", "http://i"}}}
	s := &site{missing: body(404, "")}
	cfg := wordlistConfig(t, s)
	cfg.StoredWordPress = func(_ context.Context, targets []string) (map[string]bool, error) {
		if !reflect.DeepEqual(targets, in[0].targets) {
			t.Errorf("asked about %v", targets)
		}
		return map[string]bool{"http://i": true}, nil
	}
	want := []scanPass{
		{targets: in[0].targets, excludeIDs: wordpressWordlistIDs},
		{targets: []string{"http://i"}, onlyIDs: wordpressWordlistIDs},
	}
	if got := gateWordlists(t.Context(), cfg, in); !reflect.DeepEqual(got, want) {
		t.Fatalf("passes = %+v\nwant %+v", got, want)
	}
	cfg.StoredWordPress = func(context.Context, []string) (map[string]bool, error) { return nil, errors.New("db") }
	if got := gateWordlists(t.Context(), cfg, in); !reflect.DeepEqual(got, in) {
		t.Fatalf("an unreadable store skipped the wordlists: %+v", got)
	}
}

// TestGateWordlistsPace: the check keeps to the phase's rate and concurrency,
// and a target too slow for its share of the phase runs the wordlists.
func TestGateWordlistsPace(t *testing.T) {
	var targets []string
	for i := range 6 {
		targets = append(targets, fmt.Sprintf("http://h/%d", i))
	}
	in := []scanPass{{targets: targets}}
	s := &site{missing: body(404, "")}
	cfg := wordlistConfig(t, s)
	var inFlight, peak atomic.Int64
	cfg.Edge.Fetch = func(ctx context.Context, u string) (Page, error) {
		peak.Store(max(peak.Load(), inFlight.Add(1)))
		defer inFlight.Add(-1)
		time.Sleep(time.Millisecond)
		return s.fetch(ctx, u)
	}
	cfg.Concurrency, cfg.RateLimit = 2, 200
	start := time.Now()
	if got := gateWordlists(t.Context(), cfg, in); len(got) != 1 || len(got[0].excludeIDs) == 0 {
		t.Fatalf("passes = %+v", got)
	}
	n := s.calls.Load()
	if least := time.Duration(n-1) * time.Second / 200; time.Since(start) < least {
		t.Fatalf("%d requests in %s, want at least %s at 200/s", n, time.Since(start), least)
	}
	if peak.Load() > 2 {
		t.Fatalf("%d requests in flight, want at most 2", peak.Load())
	}

	cfg.Timeout = 200 * time.Millisecond
	cfg.Edge.Fetch = func(ctx context.Context, _ string) (Page, error) { <-ctx.Done(); return Page{}, ctx.Err() }
	if got := gateWordlists(t.Context(), cfg, in); !reflect.DeepEqual(got, in) {
		t.Fatalf("a check that ran out of time skipped the wordlists: %+v", got)
	}
}

// TestRunStoppedDuringCheck: a scan cancelled while the check runs reports it.
func TestRunStoppedDuringCheck(t *testing.T) {
	cfg := wordlistConfig(t, &site{})
	ctx, cancel := context.WithCancel(t.Context())
	cfg.Targets = []string{"http://h"}
	cfg.Edge.Fetch = func(ctx context.Context, _ string) (Page, error) { cancel(); <-ctx.Done(); return Page{}, ctx.Err() }
	if err := Run(ctx, cfg); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run = %v, want context.Canceled", err)
	}
}
