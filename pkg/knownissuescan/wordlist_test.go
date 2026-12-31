package knownissuescan

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

// site answers a path with a page; every other path gets missing.
type site struct {
	pages   map[string]Page
	missing Page
	calls   atomic.Int64
}

func (s *site) fetch(_ context.Context, rawURL string) (Page, error) {
	s.calls.Add(1)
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
		want    bool
	}{
		"plain site":              {pages: map[string]Page{"/": home}, missing: notFound},
		"app shell on every path": {missing: shell},
		"redirects every path":    {missing: body(301, "")},
		"login wall":              {missing: body(401, "")},
		"bucket answering 403":    {pages: map[string]Page{"/": home}, missing: body(403, "")},
		"assets 404, pages shell": {pages: map[string]Page{"/wp-includes/css/dashicons.min.css": notFound, "/wp-content/plugins/akismet/readme.txt": notFound}, missing: shell},

		"homepage references wp-content": {pages: map[string]Page{"/": body(200, `<img src="/wp-content/uploads/a.png">`)}, missing: notFound, want: true},
		"wp-json link header":            {pages: map[string]Page{"/": {Status: 200, Header: http.Header{"Link": {`</wp-json/>; rel="https://api.w.org/"`}}}}, missing: notFound, want: true},
		"homepage hides it":              {pages: map[string]Page{"/": home, "/wp-content/plugins/index.php": body(200, "")}, missing: notFound, want: true},
		"only the login page is left":    {pages: map[string]Page{"/": home, "/wp-login.php": body(200, "log in")}, missing: notFound, want: true},
		"plugin directory forbidden":     {pages: map[string]Page{"/": home, "/wp-content/plugins/index.php": body(403, "")}, missing: notFound, want: true},
		"behind an app shell":            {pages: map[string]Page{"/wp-includes/css/dashicons.min.css": body(200, "@font-face")}, missing: shell, want: true},
		"sub-path install":               {target: "http://h/blog", pages: map[string]Page{"/": home, "/blog/": home, "/blog/wp-login.php": body(200, "log in")}, missing: notFound, want: true},
		"origin above a sub-path":        {pages: map[string]Page{"/": home, "/blog/wp-login.php": body(200, "log in")}, missing: notFound},

		"server error":   {pages: map[string]Page{"/": home}, missing: body(503, ""), want: true},
		"throttled":      {pages: map[string]Page{"/": home}, missing: body(429, ""), want: true},
		"blocked by waf": {pages: map[string]Page{"/": home}, missing: Page{Status: 403, Blocked: true}, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.target == "" {
				tc.target = "http://h"
			}
			s := &site{pages: tc.pages, missing: tc.missing}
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
	return Config{TemplatesDir: dir, GateWordlists: true, Edge: Edge{Fetch: s.fetch}}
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
