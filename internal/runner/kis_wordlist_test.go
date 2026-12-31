package runner

import (
	"net/http"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/knownissuescan"
)

// TestKnownIssueScanEdgeFetch: the wordlist gate sees each answer as sent, with
// redirects not followed and edge blocks marked.
func TestKnownIssueScanEdgeFetch(t *testing.T) {
	srv, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/moved":
			http.Redirect(w, r, "/", http.StatusFound)
		case "/blocked":
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("Content-Type", "text/html; charset=UTF-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<title>Attention Required! | Cloudflare</title>"))
		default:
			w.Header().Set("Link", "</wp-json/>")
			_, _ = w.Write([]byte("home"))
		}
	})
	_, infra := preflightRunner(t)
	fetch := (&Runner{}).knownIssueScanEdge(infra).Fetch

	home, err := fetch(t.Context(), srv.URL+"/")
	if err != nil || home.Status != 200 || string(home.Body) != "home" || home.Header.Get("Link") != "</wp-json/>" || home.Blocked {
		t.Fatalf("home = %+v, %v", home, err)
	}
	if moved, err := fetch(t.Context(), srv.URL+"/moved"); err != nil || moved.Status != http.StatusFound {
		t.Fatalf("redirect = %+v, %v; want the 302 itself", moved, err)
	}
	if blocked, err := fetch(t.Context(), srv.URL+"/blocked"); err != nil || !blocked.Blocked {
		t.Fatalf("challenge page = %+v, %v; want Blocked", blocked, err)
	}
}

func TestFormatWordlistSkip(t *testing.T) {
	line := formatWordlistSkip(knownissuescan.WordlistSkip{TemplateIDs: []string{"wordpress-plugins-detect"}, Skipped: 2, Targets: 3})
	for _, want := range []string{"wordpress-plugins-detect", "2 of 3 targets", "known_issue_scan.tech_selection off"} {
		if !strings.Contains(line, want) {
			t.Errorf("%q does not mention %q", line, want)
		}
	}
}
