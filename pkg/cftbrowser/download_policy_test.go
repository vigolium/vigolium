package cftbrowser

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestValidVersion(t *testing.T) {
	tests := []struct {
		version string
		want    bool
	}{
		{"131.0.6778.85", true},
		{"1.2.3", true},
		{"1.2", true},

		{"", false},
		{"131", false},
		{"v1.2.3", false},
		{"1.2.3 ", false},
		{"1.2.3\n", false},
		{"1.2.3/..", false},
		{"../../x", false},
		{"1..2", false},
		{"1.2.3.4.5", false},
		{strings.Repeat("7", 40), false},
		// Well-formed but for its length, so only the length bound refuses it.
		{"1111111111.1111111111.1111111111.1111111", false},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			if got := validVersion(tt.version); got != tt.want {
				t.Errorf("validVersion(%q) = %v, want %v", tt.version, got, tt.want)
			}
		})
	}
}

// TestValidateDownloadURL runs against the production allow-list, which it also
// pins: moving the download location is a deliberate change, made here too.
func TestValidateDownloadURL(t *testing.T) {
	const bucket = "https://storage.googleapis.com/chrome-for-testing-public/"
	if !reflect.DeepEqual(downloadURLPrefixes, []string{bucket}) {
		t.Fatalf("downloadURLPrefixes = %q, want only %q", downloadURLPrefixes, bucket)
	}

	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"official archive", bucket + "131.0.6778.85/linux64/chrome-linux64.zip", false},

		{"plain http", "http://storage.googleapis.com/chrome-for-testing-public/131.0.6778.85/linux64/chrome-linux64.zip", true},
		{"another host", "https://downloads.example.test/chrome-for-testing-public/131.0.6778.85/linux64/chrome-linux64.zip", true},
		{"look-alike host", "https://storage.googleapis.com.example.test/chrome-for-testing-public/131.0.6778.85/linux64/chrome-linux64.zip", true},
		{"another bucket", "https://storage.googleapis.com/someone-elses-bucket/131.0.6778.85/linux64/chrome-linux64.zip", true},
		{"bucket name as a prefix of another", "https://storage.googleapis.com/chrome-for-testing-public-mirror/chrome-linux64.zip", true},
		{"dot-dot segment", bucket + "../someone-elses-bucket/chrome-linux64.zip", true},
		{"userinfo", "https://user:pass@storage.googleapis.com/chrome-for-testing-public/131.0.6778.85/linux64/chrome-linux64.zip", true},
		{"query string", bucket + "131.0.6778.85/linux64/chrome-linux64.zip?alt=media", true},
		{"fragment", bucket + "131.0.6778.85/linux64/chrome-linux64.zip#x", true},
		{"percent-encoded dot-dot", bucket + "%2e%2e/someone-elses-bucket/chrome-linux64.zip", true},
		{"percent-encoded slash", bucket + "..%2Fsomeone-elses-bucket/chrome-linux64.zip", true},
		{"unparsable", "https://storage.googleapis.com/chrome-for-testing-public/%zz", true},
		{"empty", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateDownloadURL(tt.url)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateDownloadURL(%q) = %v, want error: %v", tt.url, err, tt.wantErr)
			}
		})
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		// The regression: as text, .85 sorts above .204.
		{"131.0.6778.204", "131.0.6778.85", 1},
		{"132.0.0.1", "131.9.9.9", 1},
		{"131.0.6778.85", "131.0.6778.85", 0},
		{"1.2.3", "1.2", 1},
		{"not-a-version", "0.0.0.1", -1},
		{"1.2.x", "1.2", -1},
		{"1.2.-3", "1.2.0", -1},
		{"", "0", -1},
	}
	for _, tt := range tests {
		t.Run(tt.a+" vs "+tt.b, func(t *testing.T) {
			if got := compareVersions(tt.a, tt.b); got != tt.want {
				t.Errorf("compareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
			}
			if got := compareVersions(tt.b, tt.a); got != -tt.want {
				t.Errorf("compareVersions(%q, %q) = %d, want %d", tt.b, tt.a, got, -tt.want)
			}
		})
	}
}

// TestFindCachedBrowserPrefersNumericallyNewest: with two cached versions the
// newer one is returned. The string sort this replaces returned .85.
func TestFindCachedBrowserPrefersNumericallyNewest(t *testing.T) {
	if !IsSupported() {
		t.Skip("needs a CfT platform")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("VIGOLIUM_STATE_DIR", "") // an inherited override would win over HOME
	root, err := cacheRoot()
	if err != nil {
		t.Fatal(err)
	}
	if !isInsideDir(root, home) {
		t.Skipf("the cache root %s does not follow HOME on this platform", root)
	}

	plat := platforms[hostPlatform()]
	cache := func(version string) string {
		dir := filepath.Join(root, "chrome-for-testing-"+version)
		bin := filepath.Join(dir, filepath.FromSlash(plat.BinPath))
		if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bin, nil, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".extracted"), []byte(version), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	cache("131.0.6778.85")
	newest := cache("131.0.6778.204")

	got, err := FindCachedBrowser()
	if err != nil {
		t.Fatalf("FindCachedBrowser: %v", err)
	}
	if !isInsideDir(got, newest) {
		t.Errorf("FindCachedBrowser = %s, want the binary under %s", got, newest)
	}
}

// TestFetchDownloadInfoRejectsBadIndex: the index is remote data, so a version
// that is not a version, or an archive outside the allowed location, fails the
// fetch instead of reaching the cache directory or the download.
func TestFetchDownloadInfoRejectsBadIndex(t *testing.T) {
	platKey, err := PlatformKey()
	if err != nil {
		t.Skip("needs a CfT platform")
	}
	longVersion := strings.Repeat("A", 200)

	tests := []struct {
		name    string
		version string
		url     string // "" for an archive on the allowed server
		wantErr string // "" when the index is acceptable
	}{
		{name: "control: an index the policy allows", version: "1.2.3"},
		{name: "version that walks out of the cache", version: "../../evil", wantErr: "unexpected version string"},
		{name: "over-long version", version: longVersion, wantErr: "unexpected version string"},
		{
			name: "archive on another origin", version: "1.2.3", url: "https://downloads.example.test/chrome.zip",
			wantErr: "not under an allowed Chrome for Testing location",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)
			archiveURL := tt.url
			if archiveURL == "" {
				archiveURL = srv.URL + "/chrome.zip"
			}
			index, err := json.Marshal(apiResponse{Channels: map[string]channelInfo{
				"Stable": {Version: tt.version, Downloads: downloadSection{Chrome: []platformDownload{
					{Platform: platKey, URL: archiveURL},
				}}},
			}})
			if err != nil {
				t.Fatal(err)
			}
			mux.HandleFunc("/index.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(index) })

			origAPI, origPrefixes := apiURL, downloadURLPrefixes
			apiURL, downloadURLPrefixes = srv.URL+"/index.json", []string{srv.URL + "/"}
			t.Cleanup(func() { apiURL, downloadURLPrefixes = origAPI, origPrefixes })

			version, url, err := fetchDownloadInfo(context.Background())
			if tt.wantErr == "" {
				if err != nil || version != tt.version || url != archiveURL {
					t.Fatalf("fetchDownloadInfo = (%q, %q, %v), want (%q, %q, nil)", version, url, err, tt.version, archiveURL)
				}
				return
			}
			if err == nil {
				t.Fatalf("fetchDownloadInfo accepted the index: version %q, url %q", version, url)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tt.wantErr)
			}
			if version != "" || url != "" {
				t.Errorf("a refused index still returned version %q, url %q", version, url)
			}
			// The refused version is quoted in the error, but only its start.
			if strings.Contains(err.Error(), strings.Repeat("A", 41)) {
				t.Errorf("error echoes more than 40 bytes of the version: %q", err)
			}
		})
	}
}

// isolateTempDir points os.TempDir at a directory of the test's own and returns
// a function listing the archives left in it. Other runs of this package
// download into the shared temp directory at the same time, so a listing of
// that one says nothing about this test.
func isolateTempDir(t *testing.T) func() []string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir) // unix
	t.Setenv("TMP", dir)    // windows
	return func() []string {
		t.Helper()
		left, err := filepath.Glob(filepath.Join(os.TempDir(), "chrome-for-testing-*.zip"))
		if err != nil {
			t.Fatal(err)
		}
		return left
	}
}

// TestDownloadRejectsOversizedArchive: an archive over maxArchiveBytes fails the
// download and leaves no temp file, whether the server declares the size or
// not; one exactly at the limit is accepted.
func TestDownloadRejectsOversizedArchive(t *testing.T) {
	orig := maxArchiveBytes
	maxArchiveBytes = 1024
	t.Cleanup(func() { maxArchiveBytes = orig })
	captureProgress(t)
	leftovers := isolateTempDir(t)

	oversized := bytes.Repeat([]byte{0xAB}, 4096)
	// streamed writes body with no Content-Length: flushing after the first
	// byte commits the response as chunked, so the client learns the size only
	// by reading it.
	streamed := func(body []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(body[:1])
			w.(http.Flusher).Flush()
			_, _ = w.Write(body[1:])
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/declared.zip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(oversized)))
		_, _ = w.Write(oversized)
	})
	mux.HandleFunc("/streamed.zip", streamed(oversized))
	mux.HandleFunc("/at-limit.zip", streamed(oversized[:1024]))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	for _, name := range []string{"declared", "streamed"} {
		t.Run(name+" size", func(t *testing.T) {
			before := leftovers()
			path, err := (&provisioner{}).downloadToTemp(context.Background(), srv.URL+"/"+name+".zip")
			if err == nil {
				_ = os.Remove(path)
				t.Fatal("downloadToTemp accepted a 4096-byte archive with a 1024-byte limit")
			}
			if !strings.Contains(err.Error(), "exceeds 1024 bytes") {
				t.Errorf("error = %q, want it to name the limit", err)
			}
			if after := leftovers(); !reflect.DeepEqual(before, after) {
				t.Errorf("temp archives before %v, after %v: the refused download was left behind", before, after)
			}
		})
	}

	t.Run("at the limit", func(t *testing.T) {
		path, err := (&provisioner{}).downloadToTemp(context.Background(), srv.URL+"/at-limit.zip")
		if err != nil {
			t.Fatalf("downloadToTemp refused an archive of exactly the limit: %v", err)
		}
		t.Cleanup(func() { _ = os.Remove(path) })
		if info, err := os.Stat(path); err != nil || info.Size() != 1024 {
			t.Errorf("downloaded archive: %v, %v; want 1024 bytes", info, err)
		}
	})
}

// TestDownloadHoldsRedirectsToTheAllowedLocation: the archive URL passed the
// policy, and so must every hop after it. A redirect out of the allowed
// location is not followed; one inside it is.
func TestDownloadHoldsRedirectsToTheAllowedLocation(t *testing.T) {
	captureProgress(t)
	leftovers := isolateTempDir(t)

	var elsewhereHits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhereHits.Add(1)
		_, _ = w.Write([]byte("not the archive you asked for"))
	}))
	t.Cleanup(elsewhere.Close)

	mux := http.NewServeMux()
	allowed := httptest.NewServer(mux)
	t.Cleanup(allowed.Close)
	mux.HandleFunc("/leaves.zip", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/chrome.zip", http.StatusFound)
	})
	mux.HandleFunc("/moved.zip", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/chrome.zip", http.StatusFound)
	})
	mux.HandleFunc("/chrome.zip", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("archive"))
	})

	origPrefixes := downloadURLPrefixes
	downloadURLPrefixes = []string{allowed.URL + "/"}
	t.Cleanup(func() { downloadURLPrefixes = origPrefixes })

	path, err := (&provisioner{}).downloadToTemp(context.Background(), allowed.URL+"/leaves.zip")
	if err == nil {
		_ = os.Remove(path)
		t.Fatal("downloadToTemp followed a redirect out of the allowed location")
	}
	if !strings.Contains(err.Error(), "not under an allowed Chrome for Testing location") {
		t.Errorf("error = %q, want the download policy's refusal", err)
	}
	if n := elsewhereHits.Load(); n != 0 {
		t.Errorf("the other origin received %d request(s); the redirect must not be followed", n)
	}
	if left := leftovers(); len(left) != 0 {
		t.Errorf("the refused download left %v behind", left)
	}

	path, err = (&provisioner{}).downloadToTemp(context.Background(), allowed.URL+"/moved.zip")
	if err != nil {
		t.Fatalf("downloadToTemp refused a redirect inside the allowed location: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(path) })
	if got, err := os.ReadFile(path); err != nil || string(got) != "archive" {
		t.Errorf("downloaded %q, %v; want the archive the redirect points at", got, err)
	}
}
