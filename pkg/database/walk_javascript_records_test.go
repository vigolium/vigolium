package database

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

func saveJSResp(t *testing.T, repo *Repository, projectUUID, host, path, contentType, body string) {
	t.Helper()
	ctx := context.Background()
	raw := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, host)
	rr, err := httpmsg.ParseRawRequest(raw)
	if err != nil {
		t.Fatalf("ParseRawRequest: %v", err)
	}
	rr = rr.WithResponse(httpmsg.NewHttpResponse(
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: " + contentType + "\r\n\r\n" + body)))
	if _, err := repo.SaveRecord(ctx, rr, "spider", projectUUID); err != nil {
		t.Fatalf("SaveRecord: %v", err)
	}
}

// TestWalkJavaScriptRecords backs the browser→JSTangle discovery bridge: the DB
// query must surface JavaScript captured for the in-scope host (by content-type
// OR .js/.mjs URL), decode its body, and never leak the HTML page or another
// host's JS.
func TestWalkJavaScriptRecords(t *testing.T) {
	db := newTestDB(t)
	repo := NewRepository(db)
	ctx := context.Background()

	saveJSResp(t, repo, DefaultProjectUUID, "app.example.com", "/assets/app.bundle", "application/javascript", "fetch('/api/users')")
	saveJSResp(t, repo, DefaultProjectUUID, "app.example.com", "/static/vendor.js", "text/plain", "axios.get('/api/orders')") // JS by URL suffix
	saveJSResp(t, repo, DefaultProjectUUID, "app.example.com", "/index.html", "text/html", "<html>not js</html>")             // skip
	saveJSResp(t, repo, DefaultProjectUUID, "other.example.com", "/x.js", "application/javascript", "fetch('/leak')")         // out of scope

	var got []string
	bodies := map[string]string{}
	err := repo.WalkJavaScriptRecords(ctx, DefaultProjectUUID, "app.example.com", 100,
		func(recordURL, contentType string, body []byte) error {
			got = append(got, recordURL)
			bodies[recordURL] = string(body)
			return nil
		})
	if err != nil {
		t.Fatalf("WalkJavaScriptRecords: %v", err)
	}
	sort.Strings(got)
	if len(got) != 2 {
		t.Fatalf("walked %d JS records, want 2: %v", len(got), got)
	}
	for _, u := range got {
		if !strings.Contains(u, "app.example.com") {
			t.Errorf("out-of-scope URL walked: %s", u)
		}
	}
	joined := bodies[got[0]] + "\n" + bodies[got[1]]
	if !strings.Contains(joined, "fetch('/api/users')") || !strings.Contains(joined, "axios.get('/api/orders')") {
		t.Errorf("decoded JS bodies missing expected source: %v", bodies)
	}

	// A callback error stops the walk and propagates.
	sentinel := fmt.Errorf("stop")
	if err := repo.WalkJavaScriptRecords(ctx, DefaultProjectUUID, "app.example.com", 100,
		func(string, string, []byte) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("callback error not propagated: %v", err)
	}

	// Empty host and nil callback are safe no-ops.
	if err := repo.WalkJavaScriptRecords(ctx, DefaultProjectUUID, "", 100, func(string, string, []byte) error { return nil }); err != nil {
		t.Fatalf("empty host should be a no-op: %v", err)
	}
	if err := repo.WalkJavaScriptRecords(ctx, DefaultProjectUUID, "app.example.com", 100, nil); err != nil {
		t.Fatalf("nil callback should be a no-op: %v", err)
	}
}

// gzipString returns plain as a gzip stream, in the string form saveJSResp
// takes for a response body.
func gzipString(t *testing.T, plain []byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(plain); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.String()
}

// TestWalkJavaScriptRecords_GzipBomb: a stored body is target-controlled, and
// one that starts with the gzip magic is inflated before the callback sees it.
// A stream that inflates past maxDecodedStoredBody must be skipped rather than
// read to its end, and must not cost the walk the records after it.
func TestWalkJavaScriptRecords_GzipBomb(t *testing.T) {
	db := newTestDB(t)
	repo := NewRepository(db)
	ctx := context.Background()

	const script = "fetch('/api/users')"
	bomb := gzipString(t, bytes.Repeat([]byte("a"), maxDecodedStoredBody+1))
	saveJSResp(t, repo, DefaultProjectUUID, "app.example.com", "/assets/bomb.js", "application/javascript", bomb)
	saveJSResp(t, repo, DefaultProjectUUID, "app.example.com", "/static/app.js", "application/javascript", gzipString(t, []byte(script)))

	var urls, bodies []string
	err := repo.WalkJavaScriptRecords(ctx, DefaultProjectUUID, "app.example.com", 100,
		func(recordURL, _ string, body []byte) error {
			urls = append(urls, recordURL)
			bodies = append(bodies, string(body))
			return nil
		})
	if err != nil {
		t.Fatalf("WalkJavaScriptRecords: %v", err)
	}
	if len(urls) != 1 {
		t.Fatalf("callback ran %d times, want 1 (the bomb is skipped): %v", len(urls), urls)
	}
	if !strings.HasSuffix(urls[0], "/static/app.js") {
		t.Errorf("walked %s, want the short script's record", urls[0])
	}
	if bodies[0] != script {
		t.Errorf("short script not inflated: got %d bytes %q", len(bodies[0]), truncateForLog(bodies[0]))
	}
}

// truncateForLog keeps a failure message readable when a body is large.
func truncateForLog(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}
