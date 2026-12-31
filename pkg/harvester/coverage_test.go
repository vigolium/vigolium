package harvester

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serve starts a server for h and returns its URL.
func serve(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestAlienVaultSource_FullPagesAndRetry(t *testing.T) {
	calls := 0
	s := NewAlienVaultSource("k")
	s.baseURL = serve(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		assert.Contains(t, []string{"/domain/example.com/url_list", "/hostname/www.example.com/url_list"}, r.URL.Path)
		assert.Equal(t, "500", r.URL.Query().Get("limit"))
		switch {
		case r.URL.Query().Get("page") == "1":
			_, _ = fmt.Fprint(w, `{"url_list":[{"url":"https://example.com/1"}],"has_next":true}`)
		case calls == 2:
			w.WriteHeader(http.StatusBadGateway)
		default:
			_, _ = fmt.Fprint(w, `{"url_list":[{"url":"https://example.com/2"}],"has_next":false}`)
		}
	})
	urls, errs := drain(s.Run(context.Background(), "example.com"))
	assert.Empty(t, errs)
	assert.Equal(t, []string{"https://example.com/1", "https://example.com/2"}, urls)
	_, errs = drain(s.Run(context.Background(), "www.example.com"))
	assert.Empty(t, errs)
}

// has_more is false whenever a search matches fewer than 10000 scans, however
// many pages those take.
func TestURLScanSource_PagesToTotal(t *testing.T) {
	calls := 0
	s := NewURLScanSource("k")
	s.baseURL = serve(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = fmt.Fprintf(w, `{"results":[{"page":{"url":"https://example.com/%d"},"sort":[%d,"x"]}],"total":3,"has_more":false}`, calls, calls)
	})
	urls, errs := drain(s.Run(context.Background(), "example.com"))
	assert.Empty(t, errs)
	assert.Equal(t, []string{"https://example.com/1", "https://example.com/2", "https://example.com/3"}, urls)
	assert.Equal(t, 3, calls)
}

func TestArquivoSource_Exhaustive(t *testing.T) {
	s := NewArquivoSource()
	var queries []string
	s.baseURL = serve(t, func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.Query().Get("limit"))
		if len(queries) == 2 {
			_, _ = fmt.Fprint(w, strings.Repeat(`{"url":"https://example.com/"}`+"\n", arquivoServerRows))
		}
	})
	New([]Source{s}, 0)
	_, errs := drain(s.Run(context.Background(), "example.com"))
	assert.Empty(t, errs)
	New([]Source{s}, 0).WithOptions(Options{Exhaustive: true})
	urls, errs := drain(s.Run(context.Background(), "example.com"))
	assert.Len(t, urls, arquivoServerRows)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "incomplete")
	assert.Equal(t, []string{"5000", ""}, queries)
}

func TestVirusTotalSource_ExhaustiveSubdomains(t *testing.T) {
	s := NewVirusTotalSource("k")
	s.baseURL = serve(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"subdomains":["api.example.com"]}`)
	})
	urls, _ := drain(s.Run(context.Background(), "example.com"))
	assert.Empty(t, urls)
	s.setExhaustive(true)
	urls, _ = drain(s.Run(context.Background(), "example.com"))
	assert.Equal(t, []string{"http://api.example.com/"}, urls)
}

func TestGetRetry_LongRetryAfterStands(t *testing.T) {
	calls := 0
	u := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	req, err := http.NewRequest(http.MethodGet, u, nil)
	require.NoError(t, err)
	resp, err := getRetry(http.DefaultClient, req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Equal(t, 1, calls)
}
