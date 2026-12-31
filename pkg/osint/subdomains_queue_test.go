package osint

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// slowHosts answers every request with an empty list after its host's latency.
type slowHosts map[string]time.Duration

func (l slowHosts) RoundTrip(r *http.Request) (*http.Response, error) {
	for host, d := range l {
		if strings.Contains(r.URL.Host, host) {
			sleep(r.Context(), d)
		}
	}
	domain := "d0.com"
	for i := range 100 {
		if d := fmt.Sprintf("d%d.com", i); strings.Contains(r.URL.String(), d) {
			domain = d
		}
	}
	return roundTrip(func(*http.Request) (int, string) {
		return 200, fmt.Sprintf(`{"subdomains":["a.%[1]s"],"count":1,"total":1,"result":{"records":[{"domain":"c.%[1]s"}]}}`, domain)
	}).RoundTrip(r)
}

// A slow source must not hold back the others in a batch.
func TestSlowSourceHoldsUpNoOther(t *testing.T) {
	isolateConfig(t)
	synctest.Test(t, func(t *testing.T) {
		var domains []string
		for i := range 40 {
			domains = append(domains, fmt.Sprintf("d%d.com", i))
		}
		cfg := &ToolConfig{Providers: map[string][]string{"jsmon": {"k"}, "whoisxmlapi": {"k"}}}
		start := time.Now()
		var mu sync.Mutex
		last := map[string]time.Duration{}
		res, err := Subdomains(t.Context(), cfg, domains, SubdomainOptions{
			Sources: []string{"subdomainapi", "jsmon", "whoisxmlapi"},
			http:    &http.Client{Transport: slowHosts{"subdomain.app": time.Second, "jsmon.sh": 20 * time.Second, "whoisxmlapi": time.Second}},
		}, func(h Host) {
			mu.Lock()
			defer mu.Unlock()
			if h.Sources[0] != "jsmon" {
				last[h.Sources[0]] = time.Since(start)
			}
		})
		if err != nil || len(res.Items) != 80 || len(res.Errors) > 0 {
			t.Fatalf("%d hosts, %v, %v", len(res.Items), res.Errors, err)
		}
		t.Logf("last result by source: %v", last)
		if last["whoisxmlapi"] > 11*time.Second || last["subdomainapi"] > 41*time.Second {
			t.Errorf("fast sources waited for the slow one: %v", last)
		}
	})
}

// A refused key ends a source after a few tries; every domain not asked about is
// reported.
func TestQueueStopsAfterRefusals(t *testing.T) {
	for _, tc := range []struct {
		name              string
		keys, code, asked int
	}{
		{"chaos", 1, 401, maxBadKeys + domainLimit - 1},
		{"chaos", 2, 401, 20},
		{"chaos", 1, 429, 20},
	} {
		var asked atomic.Int32
		c := &hostCollector{seen: map[string]*Host{}, redact: newRedactor(nil)}
		q := &sourceQueue{name: tc.name, keys: tc.keys, domains: make([]string, 20), maxTime: time.Minute, c: c,
			lookup: func(context.Context, string, func(string)) error {
				asked.Add(1)
				return statusError{host: "h", code: tc.code}
			}}
		for i := range q.domains {
			q.domains[i] = fmt.Sprint(i, ".com")
		}
		var wg sync.WaitGroup
		for range cmp.Or(domainLimits[tc.name], domainLimit) {
			wg.Go(func() { q.work(t.Context()) })
		}
		wg.Wait()
		if n := int(asked.Load()); n > tc.asked || (tc.asked == 20) != (n == 20) || len(c.errs) != 20 {
			t.Errorf("%+v: asked about %d domains, %d errors", tc, n, len(c.errs))
		}
	}
}

// The library's sources share connections between domains, keep their rate
// limit, and say when they ran out of time.
func TestSubfinderRun(t *testing.T) {
	quietProjectDiscovery()
	r, err := newSubfinderRun(t.Context(), []string{"anubis", "hudsonrock"}, SubdomainOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer r.close()
	r.client.Transport = transportFunc(func(req *http.Request) (*http.Response, error) {
		domain := path.Base(req.URL.Path)
		if domain == "slow.com" {
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
		return roundTrip(func(*http.Request) (int, string) { return 200, fmt.Sprintf(`["a.%s"]`, domain) }).RoundTrip(req)
	})
	ask := r.source("anubis", nil)
	for _, d := range []string{"x.com", "y.com"} {
		var got []string
		if err := ask(t.Context(), d, func(h string) { got = append(got, h) }); err != nil || !slices.Equal(got, []string{"a." + d}) {
			t.Errorf("%s: %v, %v", d, got, err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := ask(ctx, "slow.com", func(string) {}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("out of time: %v", err)
	}
}

func TestPacer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, start := &pacer{every: 10 * time.Second}, time.Now()
		_ = p.wait(t.Context())
		if time.Since(start) != 0 {
			t.Error("the first request waited")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if err := p.wait(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 0 {
			t.Errorf("a turn past the deadline: %v after %v", err, time.Since(start))
		}
		_ = p.wait(t.Context())
		if got := time.Since(start); got != 10*time.Second {
			t.Errorf("the next turn came after %v", got)
		}
	})
}
