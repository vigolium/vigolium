package server

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/gofiber/fiber/v3"

	"github.com/vigolium/vigolium/public"
)

const (
	testChunk    = "/_next/static/chunks/0cz1d0mv5g_q7.js"
	testManifest = "/_next/static/IyXMWhYDjEz07GZ9xnBvX/_buildManifest.js"
)

// testUI is a small dashboard build. rev makes the unhashed files differ.
func testUI(rev string) fstest.MapFS {
	img := make([]byte, 4096)
	rand.New(rand.NewSource(1)).Read(img)
	return fstest.MapFS{
		"index.html":             {Data: []byte("<html>home " + rev + strings.Repeat(" pad", 500))},
		"404.html":               {Data: []byte("<html>missing " + rev)},
		"findings/index.html":    {Data: []byte("<html>findings " + rev + strings.Repeat(" pad", 500))},
		"logo.png":               {Data: img},
		testChunk[1:]:            {Data: []byte(strings.Repeat("console.log('chunk');", 5000))},
		testManifest[1:]:         {Data: []byte("self.__BUILD_MANIFEST = " + rev + strings.Repeat(";", 500))},
		"findings/__next.$x.txt": {Data: []byte(strings.Repeat("rsc "+rev, 500))},
	}
}

func uiApp(fsys fs.FS) *fiber.App {
	app := fiber.New()
	app.Use("/", newUIHandler(fsys))
	app.Get("/api/ping", func(c fiber.Ctx) error { return c.SendString(strings.Repeat("pong", 1000)) })
	return app
}

// uiGet sends one request and returns the response with its raw body.
func uiGet(t testing.TB, app *fiber.App, method, target string, hdr ...string) (*http.Response, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	for i := 0; i < len(hdr); i += 2 {
		req.Header.Add(hdr[i], hdr[i+1])
	}
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read body: %v", method, target, err)
	}
	return resp, body
}

func gunzip(t testing.TB, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	return out
}

// TestUICachePolicy: only names that change with their content may be used
// without asking; anything else could outlive a binary upgrade.
func TestUICachePolicy(t *testing.T) {
	app := uiApp(testUI("a"))
	for target, want := range map[string]string{
		testChunk:                        uiCacheImmutable,
		"/":                              uiCacheRevalidate,
		"/index.html":                    uiCacheRevalidate,
		"/findings":                      uiCacheRevalidate,
		"/findings/":                     uiCacheRevalidate,
		"/%66indings/":                   uiCacheRevalidate,
		"/404.html":                      uiCacheRevalidate,
		"/logo.png":                      uiCacheRevalidate,
		"/findings/__next.$x.txt?_rsc=1": uiCacheRevalidate,
		testManifest:                     uiCacheRevalidate,
		// Not found: must not be pinned, a later binary may have it.
		"/_next/static/chunks/gone0000000000.js": "",
		"/api/ping":                              "",
	} {
		resp, _ := uiGet(t, app, "GET", target, "Accept-Encoding", "gzip")
		if got := resp.Header.Get("Cache-Control"); got != want {
			t.Errorf("GET %s: Cache-Control = %q, want %q", target, got, want)
		}
	}
}

// TestUIUpgradeNeverServesStalePage walks a browser through an upgrade: its
// stored copies are confirmed by the same build and replaced by the next one.
func TestUIUpgradeNeverServesStalePage(t *testing.T) {
	oldApp, sameApp, newApp := uiApp(testUI("a")), uiApp(testUI("a")), uiApp(testUI("b"))
	for _, enc := range []string{"", "gzip"} {
		for _, target := range []string{"/", "/findings/", testManifest, "/findings/__next.$x.txt"} {
			first, _ := uiGet(t, oldApp, "GET", target, "Accept-Encoding", enc)
			etag := first.Header.Get("ETag")
			if etag == "" {
				t.Fatalf("GET %s: no ETag", target)
			}
			if first.Header.Get("Last-Modified") != "" {
				t.Errorf("GET %s: Last-Modified sent, but embedded files have no known time", target)
			}
			same, body := uiGet(t, sameApp, "GET", target, "Accept-Encoding", enc, "If-None-Match", etag)
			if same.StatusCode != http.StatusNotModified || len(body) != 0 {
				t.Errorf("GET %s (%q), same build: %d with %d bytes, want an empty 304", target, enc, same.StatusCode, len(body))
			}
			for _, h := range []string{"ETag", "Cache-Control", "Vary"} {
				if same.Header.Get(h) != first.Header.Get(h) {
					t.Errorf("GET %s: 304 has %s %q, the 200 had %q", target, h, same.Header.Get(h), first.Header.Get(h))
				}
			}
			next, body := uiGet(t, newApp, "GET", target, "Accept-Encoding", enc,
				"If-None-Match", etag, "If-Modified-Since", "Fri, 01 Jan 2100 00:00:00 GMT")
			if next.StatusCode != http.StatusOK || len(body) == 0 {
				t.Errorf("GET %s (%q), new build: %d with %d bytes, want a full 200", target, enc, next.StatusCode, len(body))
			}
		}
	}
	// A date alone proves nothing about an embedded file.
	if resp, _ := uiGet(t, newApp, "GET", "/", "If-Modified-Since", "Fri, 01 Jan 2100 00:00:00 GMT"); resp.StatusCode != http.StatusOK {
		t.Errorf("If-Modified-Since alone: %d, want 200", resp.StatusCode)
	}
}

func TestUIConditionalRequests(t *testing.T) {
	app := uiApp(testUI("a"))
	plain, _ := uiGet(t, app, "GET", "/")
	zipped, _ := uiGet(t, app, "GET", "/", "Accept-Encoding", "gzip")
	tag, gzTag := plain.Header.Get("ETag"), zipped.Header.Get("ETag")
	if tag == gzTag {
		t.Fatalf("plain and gzip bytes share the strong ETag %s", tag)
	}
	for _, tt := range []struct {
		name, enc, inm string
		want           int
	}{
		{"weakened by a proxy", "gzip", "W/" + gzTag, 304},
		{"in a list", "", `"x", ` + tag, 304},
		{"any", "", "*", 304},
		{"other encoding's tag", "", gzTag, 200},
		{"unknown", "gzip", `"x"`, 200},
	} {
		if resp, _ := uiGet(t, app, "GET", "/", "Accept-Encoding", tt.enc, "If-None-Match", tt.inm); resp.StatusCode != tt.want {
			t.Errorf("%s: %d, want %d", tt.name, resp.StatusCode, tt.want)
		}
	}
}

func TestUICompression(t *testing.T) {
	fsys := testUI("a")
	app := uiApp(fsys)
	want := fsys[testChunk[1:]].Data
	base, _ := uiGet(t, app, "GET", testChunk)

	for _, tt := range []struct {
		name string
		hdr  []string
		gzip bool
	}{
		{"no Accept-Encoding", nil, false},
		{"empty", []string{"Accept-Encoding", ""}, false},
		{"identity", []string{"Accept-Encoding", "identity"}, false},
		{"gzip refused", []string{"Accept-Encoding", "gzip;q=0, br"}, false},
		{"brotli only", []string{"Accept-Encoding", "br"}, false},
		{"browser", []string{"Accept-Encoding", "gzip, deflate, br, zstd"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, body := uiGet(t, app, "GET", testChunk, tt.hdr...)
			if got := resp.Header.Get("Content-Encoding") == "gzip"; got != tt.gzip {
				t.Fatalf("Content-Encoding = %q, want gzip %v", resp.Header.Get("Content-Encoding"), tt.gzip)
			}
			if resp.ContentLength != int64(len(body)) {
				t.Errorf("Content-Length %d, body %d", resp.ContentLength, len(body))
			}
			if tt.gzip {
				if len(body) > len(want)/4 {
					t.Errorf("gzip body is %d of %d bytes", len(body), len(want))
				}
				body = gunzip(t, body)
			}
			if !bytes.Equal(body, want) {
				t.Error("body differs from the embedded file")
			}
			if resp.Header.Get("Vary") != "Accept-Encoding" {
				t.Errorf("Vary = %q", resp.Header.Get("Vary"))
			}
			if got := resp.Header.Get("Content-Type"); got != base.Header.Get("Content-Type") || !strings.Contains(got, "javascript") {
				t.Errorf("Content-Type = %q", got)
			}

			head, hb := uiGet(t, app, "HEAD", testChunk, tt.hdr...)
			if len(hb) != 0 {
				t.Errorf("HEAD sent %d body bytes", len(hb))
			}
			for _, h := range []string{"Content-Length", "Content-Encoding", "Content-Type", "Vary", "ETag", "Cache-Control"} {
				if head.Header.Get(h) != resp.Header.Get(h) {
					t.Errorf("HEAD %s = %q, GET %q", h, head.Header.Get(h), resp.Header.Get(h))
				}
			}
		})
	}

	t.Run("range is answered in full", func(t *testing.T) {
		resp, body := uiGet(t, app, "GET", testChunk, "Accept-Encoding", "gzip", "Range", "bytes=0-9")
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Range") != "" || !bytes.Equal(gunzip(t, body), want) {
			t.Errorf("status %d, Content-Range %q, %d bytes", resp.StatusCode, resp.Header.Get("Content-Range"), len(body))
		}
	})
	t.Run("image stays plain", func(t *testing.T) {
		resp, body := uiGet(t, app, "GET", "/logo.png", "Accept-Encoding", "gzip")
		if resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Vary") != "" || !bytes.Equal(body, fsys["logo.png"].Data) {
			t.Errorf("Content-Encoding %q, Vary %q, %d bytes", resp.Header.Get("Content-Encoding"), resp.Header.Get("Vary"), len(body))
		}
	})
	t.Run("other routes are untouched", func(t *testing.T) {
		resp, _ := uiGet(t, app, "GET", "/api/ping", "Accept-Encoding", "gzip")
		for _, h := range []string{"Content-Encoding", "Vary", "ETag"} {
			if resp.Header.Get(h) != "" {
				t.Errorf("%s = %q", h, resp.Header.Get(h))
			}
		}
	})
}

// countFS counts opens, to show that a file is hashed and compressed once.
type countFS struct {
	fs.FS
	mu    sync.Mutex
	opens map[string]int
}

func (f *countFS) Open(name string) (fs.File, error) {
	f.mu.Lock()
	f.opens[name]++
	f.mu.Unlock()
	return f.FS.Open(name)
}

func TestUICompressesEachFileOnce(t *testing.T) {
	fsys := &countFS{FS: testUI("a"), opens: map[string]int{}}
	asset := &uiAsset{}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() { asset.prepare(fsys, testChunk[1:]) })
	}
	wg.Wait()
	if n := fsys.opens[testChunk[1:]]; n != 1 {
		t.Errorf("file read %d times, want 1", n)
	}

	app := uiApp(testUI("a"))
	for range 32 {
		wg.Go(func() {
			if resp, body := uiGet(t, app, "GET", testChunk, "Accept-Encoding", "gzip"); resp.StatusCode != 200 || len(body) == 0 {
				t.Errorf("status %d, %d bytes", resp.StatusCode, len(body))
			}
		})
	}
	wg.Wait()
}

// TestEmbeddedUIAssets checks the policy against the real bundle and the real
// route table: every file a browser may keep for a year carries a hash in its
// name, and a page with all its assets shrinks to 40% or less.
func TestEmbeddedUIAssets(t *testing.T) {
	app := fiber.New()
	registerRoutes(app, &Handlers{}, ServerConfig{APIKeys: []string{"k"}, CORSAllowedOrigins: "https://ui.example"})
	uiFS, err := fs.Sub(public.StaticFS, "ui")
	if err != nil {
		t.Fatal(err)
	}

	hash := regexp.MustCompile(`[0-9A-Za-z_~.-]{12,}\.[a-z0-9]+$`)
	pinned := 0
	err = fs.WalkDir(uiFS, ".", func(name string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && uiHashedName(name) {
			pinned++
			if base := path.Base(name); !hash.MatchString(base) || !strings.ContainsAny(base, "0123456789") {
				t.Errorf("%s would be cached for a year but its name has no content hash", name)
			}
		}
		return err
	})
	if err != nil || pinned == 0 {
		t.Fatalf("%d hashed files, err %v", pinned, err)
	}

	page, html := uiGet(t, app, "GET", "/findings/", "Origin", "https://ui.example", "Accept-Encoding", "gzip")
	if vary := page.Header.Values("Vary"); !strings.Contains(strings.Join(vary, ","), "Origin") || !strings.Contains(strings.Join(vary, ","), "Accept-Encoding") {
		t.Errorf("Vary = %q, want CORS's Origin kept beside Accept-Encoding", vary)
	}
	full, sent := 0, len(html)
	html = gunzip(t, html)
	full += len(html)
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?:src|href)="(/_next/static/[^"]+)"`).FindAllSubmatch(html, -1) {
		target := string(m[1])
		if seen[target] {
			continue
		}
		seen[target] = true
		plain, body := uiGet(t, app, "GET", target)
		zipped, zbody := uiGet(t, app, "GET", target, "Accept-Encoding", "gzip")
		if plain.StatusCode != 200 || plain.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
			t.Errorf("%s: status %d, Content-Length %s", target, plain.StatusCode, plain.Header.Get("Content-Length"))
		}
		if zipped.Header.Get("Content-Encoding") == "gzip" {
			if !bytes.Equal(gunzip(t, zbody), body) {
				t.Errorf("%s: gzip copy differs", target)
			}
		}
		full += len(body)
		sent += len(zbody)
	}
	if len(seen) == 0 || sent > full*2/5 {
		t.Errorf("%d assets, %d bytes sent of %d", len(seen), sent, full)
	}

	// A missing chunk still falls through to auth, with nothing to pin it.
	gone, _ := uiGet(t, app, "GET", "/_next/static/chunks/gone0000000000.js")
	if gone.StatusCode != http.StatusUnauthorized || gone.Header.Get("Cache-Control") != "" || gone.Header.Get("ETag") != "" {
		t.Errorf("missing chunk: %d %v", gone.StatusCode, gone.Header)
	}
}

func BenchmarkUIAsset(b *testing.B) {
	uiFS, err := fs.Sub(public.StaticFS, "ui")
	if err != nil {
		b.Fatal(err)
	}
	names, err := fs.Glob(uiFS, "_next/static/chunks/*")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		kept := 0
		for _, name := range names {
			a := &uiAsset{}
			a.load(uiFS, name)
			kept += cap(a.gzip)
		}
		b.ReportMetric(float64(kept), "kept-B")
	}
}
