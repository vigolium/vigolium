//go:build integration

package action

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/browser"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/config"
)

// =============================================================================
// =============================================================================

// fixtureDir returns the shared spitolas HTML fixture directory name
// (test/spitolas/testdata/html/<name> at the repository root; this package is
// pkg/spitolas/internal/action). It fails the test when the directory is
// missing: http.FileServer answers 404 for a directory that does not exist, and
// a page that 404s has no candidates, so a wrong path would otherwise read as
// "the extractor found nothing".
func fixtureDir(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "..", "test", "spitolas", "testdata", "html", name)
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Fatalf("fixture directory %s is missing: %v", dir, err)
	}
	return dir
}

// setupDemoSiteServer creates a test server serving demo-site files.
func setupDemoSiteServer(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.FileServer(http.Dir(fixtureDir(t, "demo-site"))))
}

// setupSiteServer creates a test server serving site files.
func setupSiteServer(t *testing.T) *httptest.Server {
	baseDir := fixtureDir(t, "site")
	mux := http.NewServeMux()
	libServer := http.FileServer(http.Dir(filepath.Join(baseDir, "lib")))
	mux.Handle("/lib/", http.StripPrefix("/lib/", libServer))
	siteServer := http.FileServer(http.Dir(baseDir))
	mux.Handle("/", siteServer)
	return httptest.NewServer(mux)
}

// setupTestBrowser creates a headless browser for tests.
func setupTestBrowser(t *testing.T, serverURL string) *browser.Browser {
	t.Helper()
	cfg, err := config.New(serverURL)
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}
	cfg.Headless = true

	b, err := browser.New(cfg)
	if err != nil {
		t.Fatalf("Failed to create browser: %v", err)
	}
	t.Cleanup(func() {
		b.Close()
	})
	return b
}

// TestExtractDemoSite tests extraction from demo-site index.
// Expected: NUMBER_OF_CANDIDATES = 15
func TestExtractDemoSite(t *testing.T) {
	const (
		// assertEquals(15, candidates.size())
		NUMBER_OF_CANDIDATES = 15
	)

	server := setupDemoSiteServer(t)
	defer server.Close()

	b := setupTestBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("Failed to create page: %v", err)
	}

	if err := page.Navigate(server.URL + "/index.html"); err != nil {
		t.Fatalf("Failed to navigate: %v", err)
	}

	cfg, _ := config.New(server.URL)
	extractor := NewCandidateElementExtractor(cfg)
	extractor.SetClickSelectors([]string{"a"})
	// CDP detection is disabled by default
	extractor.EnableCDP(false)

	ctx := context.Background()
	actions, err := extractor.Extract(ctx, page)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}

	if len(actions) != NUMBER_OF_CANDIDATES {
		t.Errorf("len(actions) = %d, want %d",
			len(actions), NUMBER_OF_CANDIDATES)
	}
}

// TestExtractDemoSiteExcludeMenubar tests extraction with exclusions.
// Expected: NUMBER_OF_CANDIDATES = 11
func TestExtractDemoSiteExcludeMenubar(t *testing.T) {
	const (
		// assertThat(candidates, hasSize(11))
		NUMBER_OF_CANDIDATES = 11
	)

	server := setupDemoSiteServer(t)
	defer server.Close()

	b := setupTestBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("Failed to create page: %v", err)
	}

	if err := page.Navigate(server.URL + "/index.html"); err != nil {
		t.Fatalf("Failed to navigate: %v", err)
	}

	cfg, _ := config.New(server.URL)
	extractor := NewCandidateElementExtractor(cfg)
	extractor.SetClickSelectors([]string{"a"})
	extractor.AddExcludeSelector("#menubar")
	extractor.AddExcludeSelector("#menubar a")
	extractor.EnableCDP(false)

	ctx := context.Background()
	actions, err := extractor.Extract(ctx, page)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}

	if len(actions) != NUMBER_OF_CANDIDATES {
		t.Errorf("len(actions) = %d, want %d",
			len(actions), NUMBER_OF_CANDIDATES)
	}
}

// TestExtractIframeContents tests extraction from iframes.
// Expected: NUMBER_OF_CANDIDATES = 9
func TestExtractIframeContents(t *testing.T) {
	const (
		// assertThat(candidates, hasSize(9))
		NUMBER_OF_CANDIDATES = 9
	)

	server := setupSiteServer(t)
	defer server.Close()

	b := setupTestBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("Failed to create page: %v", err)
	}

	if err := page.Navigate(server.URL + "/iframe/"); err != nil {
		t.Fatalf("Failed to navigate: %v", err)
	}

	cfg, _ := config.New(server.URL)
	cfg.CrawlFrames = true
	extractor := NewCandidateElementExtractor(cfg)
	extractor.SetClickSelectors([]string{"a"})
	extractor.EnableCDP(false)

	ctx := context.Background()
	actions, err := extractor.Extract(ctx, page)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}

	if len(actions) != NUMBER_OF_CANDIDATES {
		t.Errorf("len(actions) = %d, want %d",
			len(actions), NUMBER_OF_CANDIDATES)
	}
}

// TestExtractClickablesWithCDP tests CDP-based clickable detection.
// Expected: NUMBER_OF_CANDIDATES = 1
func TestExtractClickablesWithCDP(t *testing.T) {
	const (
		// assertEquals(1, candidates.size())
		NUMBER_OF_CANDIDATES = 1
	)

	server := setupDemoSiteServer(t)
	defer server.Close()

	b := setupTestBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("Failed to create page: %v", err)
	}

	// Navigate to clickable directory
	if err := page.Navigate(server.URL + "/clickable/"); err != nil {
		t.Fatalf("Failed to navigate: %v", err)
	}

	// Wait for jQuery to attach event handlers
	if err := page.WaitStable(1000); err != nil {
		t.Logf("WaitStable: %v", err)
	}

	cfg, _ := config.New(server.URL)
	extractor := NewCandidateElementExtractor(cfg)
	extractor.EnableCDP(true)
	// Only look for elements with click handlers
	extractor.SetClickSelectors(nil) // No CSS selectors, only CDP detection

	ctx := context.Background()
	actions, err := extractor.Extract(ctx, page)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}

	if len(actions) != NUMBER_OF_CANDIDATES {
		t.Errorf("len(actions) = %d, want %d",
			len(actions), NUMBER_OF_CANDIDATES)
	}
}

// TestExtractNoFollowExternal tests that external links are excluded.
// Expected: NUMBER_OF_CANDIDATES = 2 (internal links only)
func TestExtractNoFollowExternal(t *testing.T) {
	const (
		// assertThat(extract, hasSize(2))
		NUMBER_OF_CANDIDATES = 2
	)

	// Create test HTML server with the specific test file
	htmlContent := `<!DOCTYPE html>
<html>
<body>
<a href="/internal1">Internal 1</a>
<a href="/internal2">Internal 2</a>
<a href="http://another.host.com/external">External</a>
</body>
</html>`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(htmlContent))
	}))
	defer server.Close()

	b := setupTestBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("Failed to create page: %v", err)
	}

	if err := page.Navigate(server.URL); err != nil {
		t.Fatalf("Failed to navigate: %v", err)
	}

	cfg, _ := config.New(server.URL)
	extractor := NewCandidateElementExtractor(cfg)
	extractor.SetClickSelectors([]string{"a"})
	extractor.SetFollowExternalLinks(false)

	ctx := context.Background()
	actions, err := extractor.Extract(ctx, page)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}

	if len(actions) != NUMBER_OF_CANDIDATES {
		t.Errorf("len(actions) = %d, want %d",
			len(actions), NUMBER_OF_CANDIDATES)
	}
}

// TestExtractFollowExternal tests that external links are included when enabled.
// Expected: NUMBER_OF_CANDIDATES = 3 (all links)
func TestExtractFollowExternal(t *testing.T) {
	const (
		// assertThat(extract, hasSize(3))
		NUMBER_OF_CANDIDATES = 3
	)

	// Create test HTML server with the specific test file
	htmlContent := `<!DOCTYPE html>
<html>
<body>
<a href="/internal1">Internal 1</a>
<a href="/internal2">Internal 2</a>
<a href="http://another.host.com/external">External</a>
</body>
</html>`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(htmlContent))
	}))
	defer server.Close()

	b := setupTestBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("Failed to create page: %v", err)
	}

	if err := page.Navigate(server.URL); err != nil {
		t.Fatalf("Failed to navigate: %v", err)
	}

	cfg, _ := config.New(server.URL)
	extractor := NewCandidateElementExtractor(cfg)
	extractor.SetClickSelectors([]string{"a"})
	extractor.SetFollowExternalLinks(true)

	ctx := context.Background()
	actions, err := extractor.Extract(ctx, page)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}

	if len(actions) != NUMBER_OF_CANDIDATES {
		t.Errorf("len(actions) = %d, want %d",
			len(actions), NUMBER_OF_CANDIDATES)
	}
}

// TestExtractIgnoreDownloadFiles tests that download links are excluded.
// Expected: NUMBER_OF_CANDIDATES = 12
func TestExtractIgnoreDownloadFiles(t *testing.T) {
	const (
		// assertEquals(12, candidates.size())
		NUMBER_OF_CANDIDATES = 12
	)

	// Create test HTML with download links
	htmlContent := `<!DOCTYPE html>
<html>
<body>
<!-- Regular links (should be included) -->
<a href="/page1">Page 1</a>
<a href="/page2">Page 2</a>
<a href="/page3">Page 3</a>
<a href="/page4">Page 4</a>
<a href="/page5">Page 5</a>
<a href="/page6">Page 6</a>
<a href="/page7">Page 7</a>
<a href="/page8">Page 8</a>
<a href="/page9">Page 9</a>
<a href="/page10">Page 10</a>
<a href="/page11">Page 11</a>
<a href="/page12">Page 12</a>
<!-- Download links (should be excluded) -->
<a href="/file.pdf">PDF Download</a>
<a href="/file.ps">PS Download</a>
<a href="/file.zip">ZIP Download</a>
<a href="/file.mp3">MP3 Download</a>
</body>
</html>`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(htmlContent))
	}))
	defer server.Close()

	b := setupTestBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("Failed to create page: %v", err)
	}

	if err := page.Navigate(server.URL); err != nil {
		t.Fatalf("Failed to navigate: %v", err)
	}

	cfg, _ := config.New(server.URL)
	extractor := NewCandidateElementExtractor(cfg)
	extractor.SetClickSelectors([]string{"a"})

	ctx := context.Background()
	actions, err := extractor.Extract(ctx, page)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}

	if len(actions) != NUMBER_OF_CANDIDATES {
		t.Errorf("len(actions) = %d, want %d",
			len(actions), NUMBER_OF_CANDIDATES)
	}
}

// TestExtractElementAddition tests single element addition.
// Expected: NUMBER_OF_RESULTS = 1
func TestExtractElementAddition(t *testing.T) {
	const (
		// Assert.assertEquals(1, results.size())
		NUMBER_OF_RESULTS = 1
	)

	// Create test HTML with single link
	htmlContent := `<!DOCTYPE html>
<html>
<body>
<a>Single Link</a>
</body>
</html>`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(htmlContent))
	}))
	defer server.Close()

	b := setupTestBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("Failed to create page: %v", err)
	}

	if err := page.Navigate(server.URL); err != nil {
		t.Fatalf("Failed to navigate: %v", err)
	}

	cfg, _ := config.New(server.URL)
	extractor := NewCandidateElementExtractor(cfg)
	extractor.SetClickSelectors([]string{"a"})

	ctx := context.Background()
	actions, err := extractor.Extract(ctx, page)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}

	if len(actions) != NUMBER_OF_RESULTS {
		t.Errorf("len(actions) = %d, want %d",
			len(actions), NUMBER_OF_RESULTS)
	}
}
