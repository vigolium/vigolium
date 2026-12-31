package knownissuescan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nucleiOutput "github.com/projectdiscovery/nuclei/v3/pkg/output"
)

type nopWriter struct{ nucleiOutput.Writer }

func (nopWriter) Request(string, string, string, error) {}
func (nopWriter) RequestStatsLog(string, string)        {}

type rateLog struct {
	mu    sync.Mutex
	rates []uint
}

func (l *rateLog) SetLimit(n uint) {
	l.mu.Lock()
	l.rates = append(l.rates, n)
	l.mu.Unlock()
}

type rampFixture struct {
	*rateRamp
	w         rampWriter
	log       *rateLog
	cautioned atomic.Bool
	blocked   atomic.Bool
	probeErr  atomic.Bool
	probes    atomic.Int64
}

func newRampFixture(t *testing.T, start, full int) *rampFixture {
	t.Helper()
	f := &rampFixture{log: &rateLog{}}
	f.rateRamp = newRateRamp(Edge{
		Probe: func(context.Context, string) (bool, error) {
			f.probes.Add(1)
			if f.probeErr.Load() {
				return false, errors.New("timeout")
			}
			return f.blocked.Load(), nil
		},
		Cautioned: func(string) bool { return f.cautioned.Load() },
	}, []string{"http://127.0.0.1:8080/", "http://127.0.0.1:8080/app/"}, start, full)
	if f.rateRamp == nil {
		t.Fatal("no ramp for a host that is only slow-started")
	}
	f.limiter = f.log
	f.w = rampWriter{Writer: nopWriter{}, ramp: f.rateRamp}
	return f
}

// answer records n requests answered with status.
func (f *rampFixture) answer(n int, status, response string) {
	for range n {
		f.w.Request("t", "http://127.0.0.1:8080/", "http", nil)
		f.w.RequestStatsLog(status, response)
	}
}

func (f *rampFixture) want(t *testing.T, rates ...uint) {
	t.Helper()
	if !slices.Equal(f.log.rates, rates) {
		t.Fatalf("rates set = %v, want %v", f.log.rates, rates)
	}
}

func TestRampRaisesToTheConfiguredRateOnly(t *testing.T) {
	f := newRampFixture(t, 5, 30)
	for range 6 {
		f.answer(50, "200", "")
		if !f.check(t.Context()) {
			t.Fatal("ramp ended on clean traffic")
		}
	}
	f.want(t, 10, 20, 30)
	if got := f.probes.Load(); got != 3 {
		t.Fatalf("%d probes, want one per host and step (3)", got)
	}
}

func TestRampHoldsWithoutEvidence(t *testing.T) {
	f := newRampFixture(t, 5, 20)
	f.check(t.Context()) // nothing sent yet: templates are still loading
	f.probeErr.Store(true)
	f.answer(50, "200", "")
	f.check(t.Context())
	f.want(t)
}

func TestRampStepsDownWhenRequestsFail(t *testing.T) {
	f := newRampFixture(t, 5, 20)
	f.answer(50, "200", "")
	f.check(t.Context())
	fail := func() {
		f.answer(40, "200", "")
		for range 10 {
			f.w.Request("t", "http://127.0.0.1:8080/", "http", errors.New("timeout"))
		}
		f.check(t.Context())
	}
	fail()
	fail() // never below the narrowed rate
	f.want(t, 10, 5)
	f.answer(50, "200", "")
	f.check(t.Context())
	f.want(t, 10, 5, 10)
}

func TestRampStaysNarrowAfterABlock(t *testing.T) {
	for name, block := range map[string]func(*rampFixture){
		"429":                  func(f *rampFixture) { f.answer(1, "429", "") },
		"503 with Retry-After": func(f *rampFixture) { f.answer(1, "503", "HTTP/1.1 503 X\r\nRetry-After: 5\r\n\r\n") },
		"run of 403":           func(f *rampFixture) { f.answer(forbiddenRun, "403", ""); f.answer(200, "200", "") },
		"many 403":             func(f *rampFixture) { f.answer(19, "403", ""); f.answer(20, "404", "") },
		"blocked probe":        func(f *rampFixture) { f.answer(9, "200", ""); f.blocked.Store(true) },
		"limiter verdict":      func(f *rampFixture) { f.cautioned.Store(true) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newRampFixture(t, 5, 100)
			f.answer(50, "200", "")
			f.check(t.Context())
			block(f)
			if f.check(t.Context()) {
				t.Fatal("ramp still running after a block")
			}
			f.answer(50, "200", "")
			f.check(t.Context())
			f.want(t, 10, 5)
		})
	}
}

// A block brought on by the raised rate must not end the phase at once; one at
// the narrowed rate still counts right away.
func TestSentinelSparesARaisedRate(t *testing.T) {
	blocked := func(context.Context, string) (bool, error) { return true, nil }

	f := newRampFixture(t, 5, 20)
	f.answer(50, "200", "")
	f.check(t.Context())
	probe := f.sparingRaisedRate(blocked)
	if got, _ := probe(t.Context(), "u"); got {
		t.Fatal("a block at the raised rate was reported at once")
	}
	f.want(t, 10, 5)
	f.tookBack = f.tookBack.Add(-2 * blockGrace)
	if got, _ := probe(t.Context(), "u"); !got {
		t.Fatal("a block that outlasts the grace was not reported")
	}

	f = newRampFixture(t, 5, 20)
	if got, _ := f.sparingRaisedRate(blocked)(t.Context(), "u"); !got {
		t.Fatal("a block at the narrowed rate was not reported")
	}
	var none *rateRamp
	if got, _ := none.sparingRaisedRate(blocked)(t.Context(), "u"); !got {
		t.Fatal("a block without a ramp was not reported")
	}
}

func TestRampIgnoresOrdinaryErrors(t *testing.T) {
	f := newRampFixture(t, 5, 10)
	f.answer(40, "200", "")
	f.answer(10, "403", "")
	f.answer(10, "200", "")
	f.answer(3, "503", "HTTP/1.1 503 X\r\n\r\nretry-after: not a header")
	f.check(t.Context())
	f.want(t, 10)
}

func TestNoRampForAHostNarrowedForCause(t *testing.T) {
	probe := func(context.Context, string) (bool, error) { return false, nil }
	targets := []string{"http://10.0.0.1/", "https://edge.example:8443/"}
	cautioned := func(host string) bool { return host == "edge.example" }
	never := func(string) bool { return false }
	for name, r := range map[string]*rateRamp{
		"cautioned host":  newRateRamp(Edge{Probe: probe, Cautioned: cautioned}, targets, 5, 20),
		"nothing to gain": newRateRamp(Edge{Probe: probe, Cautioned: never}, targets, 20, 20),
		"no probe":        newRateRamp(Edge{Cautioned: never}, targets, 5, 20),
		"no verdicts":     newRateRamp(Edge{Probe: probe}, targets, 5, 20),
	} {
		if r != nil {
			t.Errorf("%s: got a ramp", name)
		}
		r.attach(t.Context(), nil) // a nil ramp is inert
	}
}

// Through a real engine: a slow-started target gets the configured rate, and one
// that throttles above some rate is scanned at the narrowed rate again.
func TestRunRampsTheRate(t *testing.T) {
	defer func(d time.Duration) { rampInterval = d }(rampInterval)
	rampInterval = 400 * time.Millisecond

	dir := t.TempDir()
	for i := range 160 {
		body := fmt.Sprintf("id: t-%d\ninfo: {name: t, author: t, severity: high}\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/p%d']\n    matchers: [{type: word, words: [planted]}]\n", i, i)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("t-%d.yaml", i)), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// run scans a site that answers 429 above limit requests a second, and
	// returns when each request came, and the first 429, since the start.
	run := func(limit int) (at []time.Duration, throttledAt time.Duration) {
		var mu sync.Mutex
		inSecond := map[time.Duration]int{}
		began := time.Now()
		site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			now := time.Since(began)
			at = append(at, now)
			if inSecond[now/time.Second]++; inSecond[now/time.Second] > limit {
				if throttledAt == 0 {
					throttledAt = now
				}
				w.WriteHeader(http.StatusTooManyRequests)
			}
		}))
		defer site.Close()
		err := Run(t.Context(), Config{
			Targets: []string{site.URL}, TemplatesDir: dir, RateLimit: 80, Timeout: time.Minute,
			Edge: Edge{
				Probe:     func(context.Context, string) (bool, error) { return false, nil },
				HostLimit: func(string) (int, int) { return 10, 40 },
				Cautioned: func(string) bool { return false },
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return at, throttledAt
	}

	// 160 requests at the narrowed 20 requests/s take 7 s or more.
	if at, _ := run(1 << 30); at[len(at)-1]-at[0] > 5*time.Second {
		t.Errorf("clean target took %s: the rate was not raised", at[len(at)-1]-at[0])
	}
	if testing.Short() {
		return
	}
	at, throttledAt := run(50)
	if throttledAt == 0 {
		t.Fatal("the rate never reached the target's limit")
	}
	// The second after leaves out what was in flight at the higher rate.
	late := 0
	for _, a := range at {
		if a > throttledAt+time.Second && a <= throttledAt+2*time.Second {
			late++
		}
	}
	if late > 45 {
		t.Errorf("%d requests in the second after the back-off, want the narrowed rate (20/s)", late)
	}
}
