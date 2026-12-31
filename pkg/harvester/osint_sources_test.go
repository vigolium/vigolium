package harvester

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func init() { retryWait = time.Millisecond }

func drain(ch <-chan Result) (urls []string, errs []error) {
	for r := range ch {
		if r.Error != nil {
			errs = append(errs, r.Error)
			continue
		}
		urls = append(urls, r.URL)
	}
	return urls, errs
}

func TestScanWARCTargets(t *testing.T) {
	warc := "WARC/1.0\r\nWARC-Type: request\r\nWARC-Target-URI: https://a.test/request\r\n\r\nGET / HTTP/1.1\r\n\r\n\r\n" +
		"WARC/1.0\r\nWARC-Type: response\r\nWARC-Target-URI: <https://a.test/api?x=1>\r\n\r\n" +
		"HTTP/1.1 200 OK\r\nWARC-Target-URI: https://evil.test/in-body\r\n\r\n" + strings.Repeat("x", 200<<10) + "\r\n\r\n" +
		"WARC/1.0\r\nWARC-Target-URI: https://a.test/b.js\r\nWARC-Type: response\r\n\r\nbody"
	var got []string
	require.NoError(t, scanWARCTargets(strings.NewReader(warc), func(u string) { got = append(got, u) }))
	assert.Equal(t, []string{"https://a.test/api?x=1", "https://a.test/b.js"}, got)
}

func TestGhostArchiveSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/search" {
			assert.Equal(t, ".example.com", r.URL.Query().Get("term"))
			// Every page answers the same: the site wraps around.
			_, _ = fmt.Fprint(w, `<a href="/archive/abc">https://example.com/p?a=1&amp;b=2</a><a href="/archive/no">https://other.test/</a> Next Page`)
			return
		}
		assert.Equal(t, "/chimurai4/abc.warc", r.URL.Path)
		_, _ = fmt.Fprint(w, "WARC/1.0\r\nWARC-Type: response\r\nWARC-Target-URI: https://api.example.com/v1\r\n\r\n")
	}))
	defer srv.Close()
	s := NewGhostArchiveSource("")
	s.baseURL = srv.URL
	urls, errs := drain(s.Run(context.Background(), "example.com"))
	assert.Empty(t, errs)
	assert.Equal(t, []string{"https://example.com/p?a=1&b=2", "https://api.example.com/v1"}, urls)
}

func TestIntelXSource(t *testing.T) {
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "secret", r.Header.Get("x-key"))
		switch {
		case strings.HasPrefix(r.URL.Path, "/paid"):
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasSuffix(r.URL.Path, "/search"):
			_, _ = fmt.Fprint(w, `{"id":"s1"}`)
		case strings.HasSuffix(r.URL.Path, "/result"):
			n := polls.Add(1)
			_, _ = fmt.Fprintf(w, `{"status":%d,"selectors":[{"selectorvalue":"www.example.com/%d"},{"selectorvalue":"x@example.com"}]}`, (n+1)%2, n)
		}
	}))
	defer srv.Close()
	s := NewIntelXSource("secret", "")
	s.bases, s.pollWait = []string{srv.URL + "/paid", srv.URL + "/free"}, time.Millisecond
	urls, errs := drain(s.Run(context.Background(), "example.com"))
	assert.Empty(t, errs)
	assert.Contains(t, urls, "https://www.example.com/1")

	s.bases, s.base = s.bases[:1], ""
	_, errs = drain(s.Run(context.Background(), "example.com"))
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "key rejected")

	// subfinder's host:key form pins the endpoint, but only on the service's
	// own domain: the key is sent there.
	assert.Equal(t, []string{"https://free.intelx.io"}, NewIntelXSource("free.intelx.io:k", "").bases)
	assert.Len(t, NewIntelXSource("evil.test:k", "").bases, 2)
}

// A refusal used to end the source silently, so a harvest showed no URLs and no
// reason.
func TestRefusedSourcesReportErrors(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	otx := NewAlienVaultSource("")
	otx.baseURL = srv.URL
	us := NewURLScanSource("", "")
	us.baseURL = srv.URL
	for _, s := range []Source{otx, us} {
		_, errs := drain(s.Run(context.Background(), "example.com"))
		require.Len(t, errs, 1, s.Name())
		assert.Contains(t, errs[0].Error(), "403", s.Name())
	}
	assert.Contains(t, query, fmt.Sprintf("size=%d", urlscanAnonymousPageSize))

	h := New([]Source{otx}, time.Minute)
	for range h.Harvest(context.Background(), []string{"example.com"}) {
	}
	require.Len(t, h.Stats().SourceErrors, 1)
	assert.Equal(t, "example.com", h.Stats().SourceErrors[0].Domain)
}

func TestSelectCollections(t *testing.T) {
	idx := []ccIndexEntry{{ID: "CC-MAIN-2026-50", APIURL: "a"}, {ID: "CC-MAIN-2026-40", APIURL: "b"}, {ID: "CC-MAIN-2025-50", APIURL: "c"}}
	assert.Equal(t, []string{"a", "c"}, selectCollections(idx, 0, 2026, CaptureFilter{}))
	assert.Equal(t, []string{"a", "b"}, selectCollections(idx, 2, 2026, CaptureFilter{}))
	assert.Equal(t, []string{"a", "b", "c"}, selectCollections(idx, -1, 2026, CaptureFilter{}))
}

// OnlyDomain drops foreign URLs before the caps, so they never use up a
// domain's share.
func TestOnlyDomain(t *testing.T) {
	sh := newShaper(Options{MaxURLs: 1, OnlyDomain: true}.resolve())
	_, ok := sh.admit("example.com", "https://notexample.com/a")
	assert.False(t, ok)
	_, ok = sh.admit("example.com", "https://API.example.com:8443/x")
	assert.True(t, ok)
	assert.Equal(t, 1, sh.stats.Invalid)
}
