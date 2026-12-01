package discovery

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// wordpressLikeServer answers like a WordPress site's rewrite rules: feed/,
// rss/ and the canonical-redirecting sample-page/ work under ANY parent path,
// while real directories exist at one place only.
func wordpressLikeServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/realdir/":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>real directory index</html>"))
		case p == "/wp-includes/":
			w.WriteHeader(http.StatusForbidden)
		case p == "/wp-includes/js/":
			w.WriteHeader(http.StatusForbidden)
		case p == "/members/":
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasSuffix(p, "/secure/"):
			// Forbidden under any parent, yet a concrete file inside may be
			// served: never a reason to stop exploring.
			w.WriteHeader(http.StatusForbidden)
		case p == "/sample-page/":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html>sample page</html>"))
		case strings.HasSuffix(p, "/sample-page/"):
			http.Redirect(w, r, "/sample-page/", http.StatusMovedPermanently)
		case strings.HasSuffix(p, "/feed/atom/"):
			w.Header().Set("Content-Type", "application/atom+xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<feed>" + p + "</feed>"))
		case strings.HasSuffix(p, "/atom/"):
			http.Redirect(w, r, strings.TrimSuffix(p, "atom/")+"feed/atom/", http.StatusMovedPermanently)
		case strings.HasSuffix(p, "/feed/"):
			w.Header().Set("Content-Type", "application/rss+xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<rss>" + p + "</rss>"))
		case strings.HasSuffix(p, "/rss/"):
			http.Redirect(w, r, strings.TrimSuffix(p, "rss/")+"feed/", http.StatusMovedPermanently)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("Not Found"))
		}
	}))
}

// A directory the application answers the same way under any parent (a rewrite
// rule such as WordPress's /<anything>/feed/, including chains like
// /<anything>/feed/atom/ whose last segment alone does not vary that way) is a
// virtual route, not a directory: brute-forcing inside it and recursing again
// multiplied a
// 1-minute discovery into 30 minutes and 170k requests. Directories that only
// exist where they were found — including 401/403 ones, whose contents may
// still be served — keep being explored.
func TestOnDirectoryDiscovered_SkipsPathIndependentVirtualRoutes(t *testing.T) {
	server := wordpressLikeServer()
	defer server.Close()

	cfg := testConfig(server.URL)
	cfg.Filenames.UseObservedNames = true
	engine, err := testEngineWithConfig(cfg)
	require.NoError(t, err)
	engine.AddObservedName("index")
	engine.AddObservedName("config")

	recursed := func(dir string) bool {
		before := engine.taskQueue.Size()
		require.NoError(t, engine.OnDirectoryDiscovered(server.URL+dir, 0))
		return engine.taskQueue.Size() > before
	}

	for _, dir := range []string{"/feed/", "/comments/feed/", "/comments/rss/", "/comments/sample-page/", "/feed/atom/", "/2026/feed/atom/"} {
		require.False(t, recursed(dir), "%s answers the same under any parent; it must not be recursed into", dir)
	}
	for _, dir := range []string{"/realdir/", "/wp-includes/", "/wp-includes/js/", "/members/", "/secure/", "/sample-page/"} {
		require.True(t, recursed(dir), "%s must still be recursed into", dir)
	}
}

var controlPath = regexp.MustCompile(`^/vg[0-9a-f]{16}/vg[0-9a-f]{16}/$`)

// On a host that answers every path alike (an SPA's index.html fallback, a
// login wall redirecting everything to one page), /<random>/<dir>/ matches any
// directory, so the probe proves nothing: a real directory must still be
// explored there.
func TestOnDirectoryDiscovered_KeepsDirectoriesOnCatchAllHosts(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"spa fallback": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			if r.URL.Path == "/admin/" {
				_, _ = w.Write([]byte("<html>admin panel</html>"))
				return
			}
			_, _ = w.Write([]byte("<html><div id=root></div></html>"))
		},
		"login wall": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/login" {
				_, _ = w.Write([]byte("login"))
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			var controls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if controlPath.MatchString(r.URL.Path) {
					controls.Add(1)
				}
				h(w, r)
			}))
			defer server.Close()
			cfg := testConfig(server.URL)
			cfg.Filenames.UseObservedNames = true
			engine, err := testEngineWithConfig(cfg)
			require.NoError(t, err)
			engine.AddObservedName("index")

			for _, dir := range []string{"/admin/", "/dashboard/"} {
				before := engine.taskQueue.Size()
				require.NoError(t, engine.OnDirectoryDiscovered(server.URL+dir, 0))
				require.Greater(t, engine.taskQueue.Size(), before, "%s on a catch-all host must still be recursed into", dir)
			}
			require.Equal(t, int32(1), controls.Load(), "the random-directory control must be fetched once per host")
		})
	}
}

// A host that strips the trailing slash from EVERY path redirects /admin/ to
// /admin and /<random>/admin/ to /<random>/admin. That rule fires for any
// directory, real or not, so it proves nothing about this one: the directory
// must still be explored.
func TestOnDirectoryDiscovered_KeepsDirectoriesOnStripSlashHosts(t *testing.T) {
	var controls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if controlPath.MatchString(p) {
			controls.Add(1)
		}
		if p != "/" && strings.HasSuffix(p, "/") {
			http.Redirect(w, r, strings.TrimSuffix(p, "/"), http.StatusPermanentRedirect)
			return
		}
		switch p {
		case "/admin", "/admin/users":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html>admin</html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	cfg := testConfig(server.URL)
	cfg.Filenames.UseObservedNames = true
	engine, err := testEngineWithConfig(cfg)
	require.NoError(t, err)
	engine.AddObservedName("index")

	for _, dir := range []string{"/admin/", "/reports/"} {
		before := engine.taskQueue.Size()
		require.NoError(t, engine.OnDirectoryDiscovered(server.URL+dir, 0))
		require.Greater(t, engine.taskQueue.Size(), before, "%s on a strip-slash host must still be recursed into", dir)
	}
	require.Equal(t, int32(1), controls.Load(), "the random-directory control must be fetched once per host")
}

// redirectRule reduces a Location to the rule that made it only when the
// Location carries the request path; a redirect to a target that does not (a
// rewritten sibling, a fixed page) is left as it is and reported as such.
func TestRedirectRule(t *testing.T) {
	cases := []struct {
		name         string
		requestPath  string
		locationPath string
		wantRule     string
		wantCarries  bool
	}{
		{"strip slash", "/admin/", "/admin", "/\x00", true},
		{"strip slash, nested", "/a/b/", "/a/b", "/\x00", true},
		{"append index", "/admin/", "/admin/index.html", "/\x00/index.html", true},
		{"rewritten sibling", "/comments/rss/", "/comments/feed/", "/comments/feed/", false},
		{"root request", "/", "/login", "/login", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rule, carries := redirectRule(tc.requestPath, tc.locationPath)
			require.Equal(t, tc.wantRule, rule)
			require.Equal(t, tc.wantCarries, carries)
		})
	}
}
