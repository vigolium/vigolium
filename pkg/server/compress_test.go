package server

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/klauspost/compress/gzip"
)

// jsonList is a JSON array of about n bytes with little repetition.
func jsonList(n int, seed int64) []byte {
	r := rand.New(rand.NewSource(seed))
	var b bytes.Buffer
	b.WriteByte('[')
	for b.Len() < n {
		fmt.Fprintf(&b, `{"id":%d,"url":"https://h%d.test/%x","hash":"%016x"},`, r.Intn(1e6), r.Intn(50), r.Uint32(), r.Uint64())
	}
	b.WriteString(`{}]`)
	return b.Bytes()
}

func compressApp(routes map[string]fiber.Handler) *fiber.App {
	app := fiber.New()
	api := app.Group("/api")
	api.Use(CompressJSONMiddleware())
	for path, h := range routes {
		api.Get(path, h)
		api.Post(path, h)
	}
	return app
}

func sendJSON(body []byte, hdr ...string) fiber.Handler {
	return func(c fiber.Ctx) error {
		c.Set("Content-Type", "application/json; charset=utf-8")
		for i := 0; i < len(hdr); i += 2 {
			c.Set(hdr[i], hdr[i+1])
		}
		return c.Send(body)
	}
}

// apiSend sends one request and returns the response with its raw body.
func apiSend(t testing.TB, app *fiber.App, method, target string, hdr ...string) (*http.Response, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	for i := 0; i < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 20 * time.Second})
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

func ungzip(t testing.TB, b []byte) []byte {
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

func TestCompressJSONNegotiation(t *testing.T) {
	want := jsonList(200_000, 1)
	app := compressApp(map[string]fiber.Handler{"/list": sendJSON(want, "Vary", "Origin")})
	for _, tt := range []struct {
		name, method string
		hdr          []string
		gzip         bool
	}{
		{"browser", "GET", []string{"Accept-Encoding", "gzip, deflate, br, zstd"}, true},
		{"Go client", "GET", []string{"Accept-Encoding", "gzip"}, true},
		{"no Accept-Encoding", "GET", nil, false},
		{"empty", "GET", []string{"Accept-Encoding", ""}, false},
		{"identity", "GET", []string{"Accept-Encoding", "identity"}, false},
		{"gzip refused", "GET", []string{"Accept-Encoding", "gzip;q=0, br"}, false},
		{"brotli only", "GET", []string{"Accept-Encoding", "br"}, false},
		{"range", "GET", []string{"Accept-Encoding", "gzip", "Range", "bytes=0-9"}, false},
		{"HEAD", "HEAD", []string{"Accept-Encoding", "gzip"}, false},
		{"POST", "POST", []string{"Accept-Encoding", "gzip"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp, body := apiSend(t, app, tt.method, "/api/list", tt.hdr...)
			if got := resp.Header.Get("Content-Encoding") == "gzip"; got != tt.gzip {
				t.Fatalf("Content-Encoding = %q, want gzip %v", resp.Header.Get("Content-Encoding"), tt.gzip)
			}
			// Every variant says the answer depends on the header, so a cache
			// never hands the gzip copy to a client that cannot read it.
			if got := resp.Header.Get("Vary"); got != "Origin, Accept-Encoding" {
				t.Errorf("Vary = %q", got)
			}
			if tt.method == "HEAD" {
				if len(body) != 0 || resp.ContentLength != int64(len(want)) {
					t.Errorf("HEAD: %d body bytes, Content-Length %d", len(body), resp.ContentLength)
				}
				return
			}
			if resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
				t.Errorf("Content-Length %s, body %d", resp.Header.Get("Content-Length"), len(body))
			}
			if tt.gzip {
				if len(body) > len(want)/2 {
					t.Errorf("gzip body is %d of %d bytes", len(body), len(want))
				}
				body = ungzip(t, body)
			}
			if !bytes.Equal(body, want) {
				t.Error("body differs from what the handler sent")
			}
		})
	}
}

// TestCompressJSONLeavesOthersAlone: everything but a large, plain, successful
// JSON body must come through byte for byte, with no Vary added.
func TestCompressJSONLeavesOthersAlone(t *testing.T) {
	big := jsonList(50_000, 2)
	encoded := gzipJSON(big)
	routes := map[string]fiber.Handler{
		"/small":   sendJSON(jsonList(minCompressBytes-200, 3)),
		"/text":    func(c fiber.Ctx) error { return c.SendString(string(big)) },
		"/ndjson":  func(c fiber.Ctx) error { c.Set("Content-Type", "application/x-ndjson"); return c.Send(big) },
		"/encoded": sendJSON(encoded, "Content-Encoding", "gzip"),
		"/etag":    sendJSON(big, "ETag", `"v1"`),
		"/partial": func(c fiber.Ctx) error { c.Status(fiber.StatusPartialContent); return sendJSON(big)(c) },
		"/error":   func(c fiber.Ctx) error { c.Status(fiber.StatusBadGateway); return sendJSON(big)(c) },
		"/empty":   func(c fiber.Ctx) error { return c.SendStatus(fiber.StatusNoContent) },
		"/download": func(c fiber.Ctx) error {
			c.Set("Content-Type", "application/json")
			return c.SendStream(bytes.NewReader(big), len(big))
		},
	}
	app, plain := compressApp(routes), fiber.New()
	for path, h := range routes {
		plain.Get("/api"+path, h)
	}
	for path := range routes {
		resp, body := apiSend(t, app, "GET", "/api"+path, "Accept-Encoding", "gzip")
		base, want := apiSend(t, plain, "GET", "/api"+path, "Accept-Encoding", "gzip")
		if resp.StatusCode != base.StatusCode || !bytes.Equal(body, want) {
			t.Errorf("%s: status %d and %d bytes, want %d and %d", path, resp.StatusCode, len(body), base.StatusCode, len(want))
		}
		for _, h := range []string{"Content-Encoding", "Content-Length", "Content-Type", "ETag", "Vary"} {
			if resp.Header.Get(h) != base.Header.Get(h) {
				t.Errorf("%s: %s = %q, want %q", path, h, resp.Header.Get(h), base.Header.Get(h))
			}
		}
	}
}

// listenAPI serves app on a loopback port and returns its address.
func listenAPI(t *testing.T, app *fiber.App) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()
	t.Cleanup(func() {
		http.DefaultClient.CloseIdleConnections()
		_ = app.ShutdownWithTimeout(time.Second)
	})
	return ln.Addr().String()
}

// TestCompressJSONEventStreamIsNotHeldBack: the second event is written only
// after the client has read the first, so a buffered stream would never finish.
func TestCompressJSONEventStreamIsNotHeldBack(t *testing.T) {
	gotFirst := make(chan struct{})
	addr := listenAPI(t, compressApp(map[string]fiber.Handler{"/events": func(c fiber.Ctx) error {
		c.Set("Content-Type", "text/event-stream")
		return c.SendStreamWriter(func(w *bufio.Writer) {
			_, _ = w.WriteString("data: one\n\n")
			_ = w.Flush()
			select {
			case <-gotFirst:
				_, _ = w.WriteString("data: two\n\n")
			case <-time.After(10 * time.Second):
			}
		})
	}}))
	req, _ := http.NewRequest("GET", "http://"+addr+"/api/events", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := http.DefaultTransport.(*http.Transport).Clone().RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if enc := resp.Header.Get("Content-Encoding"); enc != "" {
		t.Fatalf("Content-Encoding = %q on an event stream", enc)
	}
	r := bufio.NewReader(resp.Body)
	if line, err := r.ReadString('\n'); err != nil || line != "data: one\n" {
		t.Fatalf("first event: %q, %v", line, err)
	}
	close(gotFirst)
	if rest, err := io.ReadAll(r); err != nil || string(rest) != "\ndata: two\n\n" {
		t.Fatalf("rest of the stream: %q, %v", rest, err)
	}
}

// TestCompressJSONConcurrent mixes sizes over shared writers, with clients that
// hang up mid-body; a pooled writer or buffer in use twice would corrupt one.
func TestCompressJSONConcurrent(t *testing.T) {
	bodies := make([][]byte, 8)
	for i := range bodies {
		bodies[i] = jsonList(3000<<i, int64(i))
	}
	addr := listenAPI(t, compressApp(map[string]fiber.Handler{"/list/:i": func(c fiber.Ctx) error {
		i, err := strconv.Atoi(c.Params("i"))
		if err != nil {
			return err
		}
		return sendJSON(bodies[i])(c)
	}}))
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for n := range 20 {
				i := (g + n) % len(bodies)
				if n%4 == 3 {
					conn, err := net.Dial("tcp", addr)
					if err != nil {
						t.Error(err)
						return
					}
					_, _ = fmt.Fprintf(conn, "GET /api/list/%d HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\r\n", i)
					_, _ = io.CopyN(io.Discard, conn, 600)
					_ = conn.Close()
					continue
				}
				// Go's client asks for gzip and decodes it by itself, as the
				// in-repo API clients do.
				resp, err := http.Get(fmt.Sprintf("http://%s/api/list/%d", addr, i))
				if err != nil {
					t.Error(err)
					return
				}
				got, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || !resp.Uncompressed || !bytes.Equal(got, bodies[i]) {
					t.Errorf("list %d: %d bytes of %d, compressed %v, %v", i, len(got), len(bodies[i]), resp.Uncompressed, err)
				}
			}
		})
	}
	wg.Wait()
}

// TestCompressJSONRealRoutes checks the wiring: after auth, on the API only.
func TestCompressJSONRealRoutes(t *testing.T) {
	app := fiber.New()
	registerRoutes(app, &Handlers{}, ServerConfig{APIKeys: []string{"k"}, CORSAllowedOrigins: "https://ui.example"})
	auth := []string{"Authorization", "Bearer k", "Origin", "https://ui.example"}

	plain, want := apiSend(t, app, "GET", "/api/modules", auth...)
	zipped, body := apiSend(t, app, "GET", "/api/modules", append(auth, "Accept-Encoding", "gzip")...)
	if plain.StatusCode != 200 || plain.Header.Get("Content-Encoding") != "" || zipped.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("status %d, Content-Encoding %q then %q", plain.StatusCode, plain.Header.Get("Content-Encoding"), zipped.Header.Get("Content-Encoding"))
	}
	if len(body) > len(want)/2 || !bytes.Equal(ungzip(t, body), want) {
		t.Errorf("%d bytes gzipped of %d, or the content differs", len(body), len(want))
	}
	if vary := strings.Join(zipped.Header.Values("Vary"), ","); !strings.Contains(vary, "Origin") || !strings.Contains(vary, "Accept-Encoding") {
		t.Errorf("Vary = %q, want CORS's Origin kept beside Accept-Encoding", vary)
	}
	for _, target := range []string{"/health", "/api/user/info"} {
		if resp, _ := apiSend(t, app, "GET", target, append(auth, "Accept-Encoding", "gzip")...); resp.Header.Get("Content-Encoding") != "" {
			t.Errorf("%s: small answer was compressed", target)
		}
	}
	if resp, _ := apiSend(t, app, "GET", "/api/modules", "Accept-Encoding", "gzip"); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("without a key: %d", resp.StatusCode)
	}
}

// TestCompressJSONReusesWriters guards the cost: a new writer per answer would
// allocate about 900 KB for a page of a few. The limit leaves room for the race
// detector, under which sync.Pool drops a quarter of what it is given.
func TestCompressJSONReusesWriters(t *testing.T) {
	const runs = 200
	body := jsonList(5000, 4)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range runs {
		gzipJSON(body)
	}
	runtime.ReadMemStats(&after)
	if got := (after.TotalAlloc - before.TotalAlloc) / runs; got > 400<<10 {
		t.Errorf("%d bytes allocated to compress a %d byte body", got, len(body))
	}
}

func BenchmarkCompressJSON(b *testing.B) {
	for _, size := range []int{2_000, 100_000, 800_000} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			body := jsonList(size, 5)
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				gzipJSON(body)
			}
		})
	}
}
