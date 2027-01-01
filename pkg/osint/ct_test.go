package osint

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The next page is asked for unless the service says that it has nothing yet.
func TestCertSpotterPaging(t *testing.T) {
	calls, results := 0, "true"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Link", `<https://api.certspotter.com/v1/issuances?after=9>; rel="next"; results="`+results+`"`)
		if r.URL.Query().Get("after") != "" {
			_, _ = fmt.Fprint(w, `[]`)
			return
		}
		_, _ = fmt.Fprint(w, `[{"id":"9","dns_names":["a.example.com"]}]`)
	}))
	defer srv.Close()
	ct := newCTClient(srv.Client())
	ct.certSpotterURL = srv.URL
	for _, want := range []int{2, 1} {
		calls = 0
		var hosts []string
		if err := ct.certSpotter(t.Context(), "example.com", func(h string) { hosts = append(hosts, h) }); err != nil || len(hosts) != 1 || calls != want {
			t.Errorf("results=%s: hosts %v after %d requests, want %d; %v", results, hosts, calls, want, err)
		}
		results = "false"
	}
}
