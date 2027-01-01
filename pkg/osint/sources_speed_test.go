package osint

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Answers that take longer than the wait between two requests are read side by
// side, each still asked for once and in its turn.
func TestSlowPagesOverlap(t *testing.T) {
	isolateConfig(t)
	specs := make([]string, 60)
	for i := range specs {
		specs[i] = fmt.Sprintf(`"%d":{"swaggerUrl":"https://api.apis.guru/v2/specs/%d"}`, i, i)
	}
	for _, tc := range []struct {
		name, key string
		latency   time.Duration
		requests  int
		within    time.Duration
		answer    roundTrip
	}{
		{"apisguru", "", 300 * time.Millisecond, 61, 7 * time.Second, route("com.json", `{"apis":{`+strings.Join(specs, ",")+`}}`, "/specs/", `{}`)},
		{"criminalip", "k", 3 * time.Second, 4, 9 * time.Second, route("reports", `{"status":200,"data":{"reports":[{"scan_id":1,"u":"example.com"},{"scan_id":2,"u":"example.com"},{"scan_id":3,"u":"example.com"}]}}`, "", `{"status":200,"data":{}}`)},
		{"jsmon", "k", 3 * time.Second, 20, 24 * time.Second, route("", `{"total_pages":20,"subdomains":["a.example.com"]}`)},
		{"onyphe", "k", 3 * time.Second, 10, 13 * time.Second, route("", `{"max_page":5,"results":[{}]}`)},
		{"shodan", "k", 3 * time.Second, 5, 13 * time.Second, route("/dns/", `{}`, "", `{"total":150,"matches":[`+repeated(100, "{}")+`]}`)},
		{"zoomeyeapi", "zoomeye.ai:k", 3 * time.Second, 20, 24 * time.Second, route("", `{"code":60000,"total":20000,"data":[{}]}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, requests := nativeSourceNamed(tc.name), 0
				var (
					mu   sync.Mutex
					last time.Time
				)
				start := time.Now()
				q := &sourceQuery{domain: "example.com", keys: []string{tc.key}, pace: &pacer{every: s.every}, emit: func(string) {}}
				q.http = &http.Client{Transport: lateAnswer(func(r *http.Request) (int, string) {
					mu.Lock()
					defer mu.Unlock()
					if gap := time.Since(last); gap < s.every {
						t.Errorf("%s: %v between two requests, want %v", tc.name, gap, s.every)
					}
					last = time.Now()
					requests++
					return tc.answer(r)
				}, tc.latency)}
				err := s.fetch(t.Context(), q)
				t.Logf("%s: %d requests in %v", tc.name, requests, time.Since(start))
				if err != nil || requests != tc.requests || time.Since(start) > tc.within {
					t.Errorf("%s: %d requests in %v, error %v; want %d within %v", tc.name, requests, time.Since(start), err, tc.requests, tc.within)
				}
			})
		})
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// lateAnswer is answer after a delay.
func lateAnswer(answer roundTrip, d time.Duration) transportFunc {
	return func(r *http.Request) (*http.Response, error) {
		resp, err := answer.RoundTrip(r)
		sleep(r.Context(), d)
		return resp, err
	}
}
