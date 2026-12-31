package runner

import (
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/vigolium/vigolium/pkg/agent/recon"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/knownissuescan"
	"github.com/vigolium/vigolium/pkg/types"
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

// TestStoredWordPress: each kind of stored evidence counts for the targets at or
// above it on its own origin and project, and look-alikes do not.
func TestStoredWordPress(t *testing.T) {
	repo, db := newHarvestTestRepo(t)
	const project = "proj-wp"
	record := func(proj, rawURL string, status int, body, tech string) {
		t.Helper()
		u, _ := url.Parse(rawURL)
		port, _ := strconv.Atoi(u.Port())
		rec := &database.HTTPRecord{
			UUID: uuid.NewString(), ProjectUUID: proj, Scheme: u.Scheme, Hostname: u.Hostname(), Port: port,
			Method: "GET", Path: u.Path, URL: rawURL, HTTPVersion: "HTTP/1.1", RequestHash: uuid.NewString(),
			StatusCode: status, HasResponse: true, RawResponse: []byte("HTTP/1.1 200 OK\r\n\r\n" + body + "\x00\xff"),
		}
		if tech != "" {
			rec.Technology = []string{tech}
		}
		if _, err := db.NewInsert().Model(rec).Exec(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	const ref = `<img src="/wp-content/uploads/a.png">`
	record(project, "http://path.test:8080/blog/wp-login.php", 200, "", "")
	record(project, "http://body.test:8080/about", 200, ref, "")
	record(project, "http://body.test:9090/about", 200, "nothing", "")
	record(project, "http://tech.test:8080/", 200, "", "WordPress")
	record(project, "http://none.test:8080/wp-login.php", 404, "Cannot GET /wp-content/x", "")
	record(project, "http://none.test:8080/icons.css", 200, ".fa-wordpress{}", "")
	record("proj-other", "http://none.test:8080/a", 200, ref, "")
	if _, err := db.NewInsert().Model(&database.Finding{
		ProjectUUID: project, URL: "http://find.test:8080/x", Hostname: "find.test", ModuleID: "wp-misconfig",
		ModuleName: "x", Severity: "info", FindingHash: "h", HTTPRecordUUIDs: []string{},
	}).Exec(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveHostObservations(t.Context(), project, "s", []database.HostObservationInput{{
		Hostname: "print.test", Port: 8080, Complete: true,
		Fingerprint: &recon.TechStackReport{Stacks: []recon.StackDetection{{Name: "WordPress"}}},
	}}); err != nil {
		t.Fatal(err)
	}

	r := &Runner{repository: repo, options: &types.Options{ProjectUUID: project}}
	got, err := r.storedWordPress(t.Context(), []string{
		"http://path.test:8080", "http://path.test:8080/blog", "http://path.test:8080/shop",
		"http://body.test:8080", "http://body.test:9090", "http://tech.test:8080", "http://none.test:8080",
		"http://find.test:8080", "http://print.test:8080/sub",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"http://path.test:8080": true, "http://path.test:8080/blog": true, "http://body.test:8080": true,
		"http://tech.test:8080": true, "http://find.test:8080": true, "http://print.test:8080/sub": true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stored evidence = %v\nwant %v", got, want)
	}
}
