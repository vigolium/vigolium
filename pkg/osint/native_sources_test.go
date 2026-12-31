package osint

import (
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

// roundTrip lets a test answer a source's requests, whatever host they go to.
type roundTrip func(*http.Request) (int, string)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body := f(r)
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// askSource runs one native source about example.com against answer and returns
// the hosts under it, sorted and without duplicates.
func askSource(t *testing.T, name string, keys []string, answer roundTrip) ([]string, error) {
	t.Helper()
	s := nativeSourceNamed(name)
	if s == nil {
		t.Fatalf("no native source %q", name)
	}
	var (
		mu    sync.Mutex
		hosts []string
	)
	err := s.fetch(t.Context(), &sourceQuery{
		domain: "example.com", keys: keys, pace: &pacer{}, http: &http.Client{Transport: answer},
		emit: func(h string) {
			if h = normalizeHost(h); strings.HasSuffix(h, ".example.com") {
				mu.Lock()
				defer mu.Unlock()
				hosts = append(hosts, h)
			}
		},
	})
	slices.Sort(hosts)
	return slices.Compact(hosts), err
}

func TestHostsIn(t *testing.T) {
	text := `https:%2F%2Fa.example.com/x %252Fb.example.com "\u002fc.example.com" \nd.example.com
		E.EXAMPLE.com. evil-example.com f.example.com.evil.net x.example.community *.g.example.com user@h.example.com 2fa.example.com`
	want := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com",
		"g.example.com", "h.example.com", "2fa.example.com"}
	if got := hostsIn(text, "example.com"); !slices.Equal(got, want) {
		t.Errorf("hostsIn = %v\nwant %v", got, want)
	}
}

func TestNativeSourceTable(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range nativeSources {
		if s.name != strings.ToLower(s.name) || s.fetch == nil || seen[s.name] {
			t.Errorf("bad or duplicate entry %q", s.name)
		}
		seen[s.name] = true
	}
}
