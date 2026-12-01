package discovery

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vigolium/vigolium/pkg/deparos/config"
)

// Sibling directories that merely share a name prefix are not a wildcard: on a
// WordPress-like host /wp-admin/, /wp-content/, /wp-includes/ and /wp-json/
// are four real directories, and each must be explored.
func TestWildcardModule_Engine_KeepsSiblingsThatShareAPrefix(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wp-admin/", "/wp-content/", "/wp-includes/", "/wp-json/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html>" + r.URL.Path + "</html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	cfg := testConfig(server.URL)
	cfg.Filenames.UseObservedNames = true
	cfg.Modules = config.DefaultModuleConfig()
	engine, err := testEngineWithConfig(cfg)
	require.NoError(t, err)
	engine.AddObservedName("index")

	for _, dir := range []string{"/wp-admin/", "/wp-content/", "/wp-includes/", "/wp-json/"} {
		before := engine.taskQueue.Size()
		require.NoError(t, engine.OnDirectoryDiscovered(server.URL+dir, 0))
		require.Greater(t, engine.taskQueue.Size(), before, "%s must be recursed into", dir)
	}
	require.False(t, engine.taskFilter.IsBlocked(server.URL+"/wp-content/"), "a real sibling must not be blocked")
}

// The probe is the evidence behind a wildcard-prefix verdict, so each case is
// a host shape it must tell apart: a prefix catch-all is the only one that may
// read as a wildcard.
func TestPrefixAnswersAnything(t *testing.T) {
	html := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>" + r.URL.Path + "</html>"))
	}
	notFound := func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }

	tests := []struct {
		name    string
		handler http.HandlerFunc
		dir     string
		prefix  string
		want    bool
	}{
		{
			// The random /admin<random>/ is a 404: four real directories.
			name: "real siblings",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/admin1/", "/admin2/", "/admin3/", "/admin4/":
					html(w, r)
				default:
					notFound(w)
				}
			},
			dir:    "/admin4/",
			prefix: "/admin",
			want:   false,
		},
		{
			name: "prefix catch-all",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/admin") {
					html(w, r)
					return
				}
				notFound(w)
			},
			dir:    "/admin4/",
			prefix: "/admin",
			want:   true,
		},
		{
			name: "prefix catch-all by redirect",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/admin") {
					http.Redirect(w, r, "/login", http.StatusFound)
					return
				}
				notFound(w)
			},
			dir:    "/admin4/",
			prefix: "/admin",
			want:   true,
		},
		{
			// An SPA fallback or soft-404 page answers the sibling WITHOUT the
			// prefix the same way, so the prefix is not what makes it answer.
			name:    "whole-host catch-all",
			handler: html,
			dir:     "/admin4/",
			prefix:  "/admin",
			want:    false,
		},
		{
			// Only a 2xx or 3xx member counts as a hit: files under a
			// forbidden prefix may still be served.
			name: "member is forbidden",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/admin") {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				notFound(w)
			},
			dir:    "/admin4/",
			prefix: "/admin",
			want:   false,
		},
		{
			// The control keeps the prefix's parent directory, so a sibling
			// without the prefix is /api/users/<random>/, not /<random>/.
			name: "nested prefix",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/api/users/item") {
					html(w, r)
					return
				}
				notFound(w)
			},
			dir:    "/api/users/item4/",
			prefix: "/api/users/item",
			want:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(tt.handler)
			defer server.Close()

			engine, err := testEngineWithConfig(testConfig(server.URL))
			require.NoError(t, err)
			dirURL, err := url.Parse(server.URL + tt.dir)
			require.NoError(t, err)

			wildcard, ok := engine.prefixAnswersAnything(dirURL, tt.prefix)
			require.True(t, ok, "every probe request can be made")
			require.Equal(t, tt.want, wildcard)
		})
	}
}
