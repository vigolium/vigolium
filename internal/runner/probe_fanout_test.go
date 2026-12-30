package runner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/core/services"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/input/source"
	"github.com/vigolium/vigolium/pkg/types"
)

func TestProbeConcurrencyFor(t *testing.T) {
	for _, tc := range []struct {
		limit uint64
		known bool
		want  int
	}{
		{0, false, 256}, {20000, true, 256}, {1024, true, 256}, {256, true, 64}, {32, true, 20},
		{^uint64(0), true, 256},
	} {
		if got := probeConcurrencyFor(tc.limit, tc.known); got != tc.want {
			t.Errorf("probeConcurrencyFor(%d, %v) = %d, want %d", tc.limit, tc.known, got, tc.want)
		}
	}
}

// Targets reached through a proxy all connect to it, so the per-host cap
// applies; a proxy the targets bypass changes nothing.
func TestProbeConcurrencyProxy(t *testing.T) {
	clearProxyEnv(t)
	direct := probeConcurrency("", []string{"http://a.example/"})
	if direct <= maxProbesPerHost {
		t.Skipf("open-file limit too low: width %d", direct)
	}
	if got := probeConcurrency("http://127.0.0.1:8080", []string{"http://a.example/"}); got != maxProbesPerHost {
		t.Errorf("--proxy: %d, want %d", got, maxProbesPerHost)
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:8080")
	if got := probeConcurrency("", []string{"http://a.example/"}); got != direct {
		t.Errorf("proxy for another scheme: %d, want %d", got, direct)
	}
	if got := probeConcurrency("", []string{"http://a.example/", "https://b.example/"}); got != maxProbesPerHost {
		t.Errorf("one target proxied: %d, want %d", got, maxProbesPerHost)
	}
}

// rendezvous blocks callers until n of them are present at once, so its full
// channel closing proves n ran concurrently without measuring time.
type rendezvous struct {
	n    int
	full chan struct{}

	mu       sync.Mutex
	in, peak int
}

func newRendezvous(n int) *rendezvous {
	return &rendezvous{n: n, full: make(chan struct{})}
}

func (r *rendezvous) wait() {
	r.mu.Lock()
	r.in++
	if r.in > r.peak {
		r.peak = r.in
		if r.peak == r.n {
			close(r.full)
		}
	}
	r.mu.Unlock()
	select {
	case <-r.full:
	case <-time.After(2 * time.Second):
	}
	r.mu.Lock()
	r.in--
	r.mu.Unlock()
}

func (r *rendezvous) check(t *testing.T) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peak < r.n {
		t.Errorf("at most %d hosts in flight at once, want %d", r.peak, r.n)
	}
}

func TestForEachTargetBounds(t *testing.T) {
	var targets []string
	for i := range 90 { // one busy host, listed first
		targets = append(targets, fmt.Sprintf("http://busy.example/%d", i))
	}
	for i := range 90 {
		targets = append(targets, fmt.Sprintf("http://h%d.example/", i))
	}
	var mu sync.Mutex
	var all, busy, maxAll, maxBusy int
	var got []string
	forEachTarget(targets, 60, func(target string) {
		isBusy := breakerKeyForTarget(target) == "busy.example:80"
		mu.Lock()
		got = append(got, target)
		all++
		maxAll = max(maxAll, all)
		if isBusy {
			busy++
			maxBusy = max(maxBusy, busy)
		}
		mu.Unlock()
		time.Sleep(2 * time.Millisecond)
		mu.Lock()
		all--
		if isBusy {
			busy--
		}
		mu.Unlock()
	})
	slices.Sort(got)
	want := slices.Clone(targets)
	slices.Sort(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("called for %d targets, want each of %d once", len(got), len(want))
	}
	if maxAll > 60 || maxBusy > maxProbesPerHost {
		t.Errorf("in flight: %d (cap 60), one host %d (cap %d)", maxAll, maxBusy, maxProbesPerHost)
	}
	forEachTarget(nil, 60, func(string) { t.Error("called for an empty list") })
}

// A panicking call must surface, not leave the other workers waiting.
func TestForEachTargetPanic(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("panic was swallowed")
		}
	}()
	forEachTarget([]string{"http://a/", "http://b/", "http://c/"}, 2, func(target string) {
		if target == "http://b/" {
			panic("boom")
		}
	})
}

// startServer starts a server for h. The process-wide dialer remembers a refused
// host:port for good, and the system may hand out a port an earlier test found
// closed, so a server the dialer cannot reach is replaced.
func startServer(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	for {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		dialer := network.CurrentDialer()
		if dialer == nil {
			return srv.URL
		}
		if conn, err := dialer.Dial(context.Background(), "tcp", srv.Listener.Addr().String()); err == nil {
			_ = conn.Close()
			return srv.URL
		}
	}
}

// manyHosts starts n servers (n distinct host:port) sharing h.
func manyHosts(t *testing.T, n int, h http.HandlerFunc) []string {
	t.Helper()
	urls := make([]string, n)
	for i := range n {
		urls[i] = startServer(t, h) + "/"
	}
	return urls
}

// Hosts slow to answer are waited for together: 60 of them, three times the
// per-host cap, are all in flight at once, and all count as reached.
func TestPreflightProbesHostsTogether(t *testing.T) {
	clearProxyEnv(t)
	meet := newRendezvous(60)
	targets := manyHosts(t, 60, func(http.ResponseWriter, *http.Request) { meet.wait() })
	r, infra := preflightRunner(t)
	o := admissionOutcome(TargetAdmission{Admitted: targets})
	if err := r.runPreflight(context.Background(), infra, targets, &o); err != nil {
		t.Fatal(err)
	}
	if o.Targets.Reached != 60 || len(o.Targets.Unreachable) != 0 {
		t.Fatalf("tally = %+v, want 60 reached", o.Targets)
	}
	meet.check(t)
}

func seedRunner(t *testing.T, targets []string, tune ...func(*types.Options)) (*Runner, *phaseInfra, *phaseTracker) {
	t.Helper()
	r, infra := preflightRunner(t, tune...)
	r.options.Targets = targets
	infra.svc = &services.Services{Options: r.options}
	r.inputSource = source.NewTargetSource(targets, nil)
	tracker := &phaseTracker{phase: string(PhaseSeed), start: time.Now()}
	r.currentPhase.Store(tracker)
	return r, infra, tracker
}

// abort drops the connection without an answer: a transport failure.
func abort(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

// A target that did not answer the preflight gets one more request in the seed
// phase, after the live ones and with no retry; one that has recovered by then
// is seeded like any other.
func TestSeedRetriesUnreachableOnceAndLast(t *testing.T) {
	var mu sync.Mutex
	var log []string
	var recovered atomic.Bool
	serve := func(name string, down func() bool) string {
		return startServer(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			log = append(log, name)
			mu.Unlock()
			if down() {
				abort(w, r)
			}
			_, _ = io.WriteString(w, "<html>ok</html>")
		}) + "/"
	}
	dead := serve("dead", func() bool { return true })
	blip := serve("blip", func() bool { return !recovered.Load() })
	live := serve("live", func() bool { return false })
	targets := []string{dead, blip, live}
	r, infra, _ := seedRunner(t, targets, func(o *types.Options) { o.Retries = 1; o.Concurrency = 1 })

	o := admissionOutcome(TargetAdmission{Admitted: targets})
	if err := r.runPreflight(context.Background(), infra, targets, &o); err != nil {
		t.Fatal(err)
	}
	if o.Targets.Reached != 1 || len(o.Targets.Unreachable) != 2 || o.State != database.PhasePartial {
		t.Fatalf("preflight outcome = %+v", o)
	}
	mu.Lock()
	log = nil
	mu.Unlock()
	recovered.Store(true)

	if err := r.seedCLITargets(context.Background(), infra); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(log) != 3 || log[0] != "live" {
		t.Fatalf("seed requests = %v, want live first, then dead and blip once each", log)
	}
	rest := slices.Sorted(slices.Values(log[1:]))
	if !reflect.DeepEqual(rest, []string{"blip", "dead"}) {
		t.Errorf("seed requests = %v, want dead and blip once each", log)
	}
}

// Seeding unreachable hosts is as wide as the preflight, whatever --concurrency
// is: their timeouts run together.
func TestSeedUnreachableHostsTogether(t *testing.T) {
	clearProxyEnv(t)
	meet := newRendezvous(60)
	var up atomic.Bool
	targets := manyHosts(t, 60, func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			abort(w, r)
		}
		meet.wait()
	})
	live := manyHosts(t, 1, func(http.ResponseWriter, *http.Request) {})
	targets = append(targets, live...)
	r, infra, _ := seedRunner(t, targets, func(o *types.Options) { o.Concurrency = 4 })
	o := admissionOutcome(TargetAdmission{Admitted: targets})
	if err := r.runPreflight(context.Background(), infra, targets, &o); err != nil {
		t.Fatal(err)
	}
	up.Store(true)
	if err := r.seedCLITargets(context.Background(), infra); err != nil {
		t.Fatal(err)
	}
	meet.check(t)
}

// Many unreachable URLs on one host stay within --concurrency there, and each
// is still tried.
func TestSeedUnreachableSameHostBounded(t *testing.T) {
	var inFlight, peak, hits atomic.Int64
	var up atomic.Bool
	busy := startServer(t, func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			abort(w, r)
		}
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		hits.Add(1)
		time.Sleep(3 * time.Millisecond)
	})
	targets := manyHosts(t, 1, func(http.ResponseWriter, *http.Request) {})
	for i := range 30 {
		targets = append(targets, fmt.Sprintf("%s/%d", busy, i))
	}
	r, infra, tracker := seedRunner(t, targets, func(o *types.Options) { o.Concurrency = 4 })
	o := admissionOutcome(TargetAdmission{Admitted: targets})
	if err := r.runPreflight(context.Background(), infra, targets, &o); err != nil {
		t.Fatal(err)
	}
	up.Store(true)
	if err := r.seedCLITargets(context.Background(), infra); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 30 || peak.Load() > 4 {
		t.Errorf("hits = %d (want 30), peak on one host = %d (cap 4)", hits.Load(), peak.Load())
	}
	if len(tracker.reasons) != 0 {
		t.Errorf("seed phase reasons = %v, want none", tracker.reasons)
	}
}
