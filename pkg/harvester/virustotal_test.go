package harvester

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestVirusTotalSource_SendsKeyAndDomain(t *testing.T) {
	tests := []struct {
		name   string
		apiKey string
		domain string
	}{
		{"plain values", "FAKE-VT-KEY-0001", "example.com"},
		// A value holding query syntax must arrive as one parameter, not split
		// the query or smuggle in a second one.
		{"values that need escaping", "FAKE VT&KEY=0001", "example.com&apikey=other"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotQuery url.Values
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotQuery = r.URL.Query()
				_, _ = fmt.Fprint(w, `{"detected_urls":[{"url":"https://example.com/a"}],"undetected_urls":[["https://example.com/b"]]}`)
			}))
			defer server.Close()

			src := &VirusTotalSource{apiKey: tt.apiKey, client: server.Client(), baseURL: server.URL}

			var got []string
			for r := range src.Run(context.Background(), tt.domain) {
				if r.Error != nil {
					t.Fatalf("unexpected error: %v", r.Error)
				}
				if r.Source != "virustotal" {
					t.Errorf("result source = %q, want virustotal", r.Source)
				}
				got = append(got, r.URL)
			}

			if v := gotQuery["apikey"]; len(v) != 1 || v[0] != tt.apiKey {
				t.Errorf("apikey = %q, want exactly %q", v, tt.apiKey)
			}
			if v := gotQuery["domain"]; len(v) != 1 || v[0] != tt.domain {
				t.Errorf("domain = %q, want exactly %q", v, tt.domain)
			}

			// One detected and one undetected URL, in that order, and nothing else.
			want := []string{"https://example.com/a", "https://example.com/b"}
			if len(got) != len(want) {
				t.Fatalf("emitted %v, want %v", got, want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Errorf("emitted[%d] = %q, want %q", i, got[i], want[i])
				}
			}
		})
	}
}

// TestVirusTotalSource_TransportErrorRedactsKey guards the API key: it travels
// as a query parameter, net/http puts the whole URL in the error for a failed
// or unbuildable request, and the harvester logs every source error.
func TestVirusTotalSource_TransportErrorRedactsKey(t *testing.T) {
	// A server that is closed before use -> connection refused, no API reply.
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()

	tests := []struct {
		name     string
		baseURL  string
		wantHost string // empty when the URL has no usable host to keep
	}{
		{"request fails in transport", closedURL, "127.0.0.1"},
		{"request cannot be built", "http://[::1/vtapi/v2/domain/report", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := &VirusTotalSource{
				apiKey:  "FAKE-VT-KEY-0001",
				client:  &http.Client{Timeout: 5 * time.Second},
				baseURL: tt.baseURL,
			}

			var gotErr error
			for r := range src.Run(context.Background(), "example.com") {
				if r.Error != nil {
					gotErr = r.Error
					continue
				}
				t.Errorf("unexpected URL result %q", r.URL)
			}

			if gotErr == nil {
				t.Fatal("expected an error result")
			}
			msg := gotErr.Error()
			for _, secret := range []string{"FAKE-VT-KEY-0001", "apikey"} {
				if strings.Contains(msg, secret) {
					t.Errorf("error leaks %q: %v", secret, gotErr)
				}
			}
			// The host stays visible so an operator can tell which upstream failed.
			if tt.wantHost != "" && !strings.Contains(msg, tt.wantHost) {
				t.Errorf("error should keep the host %q: %v", tt.wantHost, gotErr)
			}
		})
	}
}

func TestVirusTotalSource_Metadata(t *testing.T) {
	src := NewVirusTotalSource("k")
	if got := src.Name(); got != "virustotal" {
		t.Errorf("Name() = %q, want virustotal", got)
	}
	if !src.NeedsKey() {
		t.Error("NeedsKey() = false, want true")
	}
	if src.baseURL != virustotalReportURL {
		t.Errorf("baseURL = %q, want %q", src.baseURL, virustotalReportURL)
	}
}
