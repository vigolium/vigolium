package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/core/egress"
	"github.com/vigolium/vigolium/pkg/core/hosterrors"
	"github.com/vigolium/vigolium/pkg/core/services"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/diagnostics"
	vighttp "github.com/vigolium/vigolium/pkg/http"
	"github.com/vigolium/vigolium/pkg/input/source"
	"github.com/vigolium/vigolium/pkg/types"
)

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
		t.Errorf("at most %d in flight at once, want %d", r.peak, r.n)
	}
}

// inFlight tracks the highest number of overlapping calls per key.
type inFlight struct {
	mu        sync.Mutex
	now, peak map[string]int
}

func (f *inFlight) hold(key string) {
	f.mu.Lock()
	if f.now == nil {
		f.now, f.peak = map[string]int{}, map[string]int{}
	}
	f.now[key]++
	f.peak[key] = max(f.peak[key], f.now[key])
	f.mu.Unlock()
	time.Sleep(2 * time.Millisecond)
	f.mu.Lock()
	f.now[key]--
	f.mu.Unlock()
}

// Every target is called for once; names of one server share its cap, and so
// do targets whose server is not known, while the total goes up to maxProbes.
func TestForEachTargetBounds(t *testing.T) {
	var targets []string
	for i := range 90 {
		targets = append(targets, fmt.Sprintf("shared/%d", i), fmt.Sprintf("unknown/%d", i))
	}
	for i := range 200 {
		targets = append(targets, fmt.Sprintf("own%d/", i))
	}
	serverOf := func(_ context.Context, target string) (string, bool) {
		server, _, _ := strings.Cut(target, "/")
		return server, server != "unknown"
	}
	var perServer, all inFlight
	var mu sync.Mutex
	var got []string
	forEachTarget(context.Background(), targets, maxProbesPerServer, serverOf, func(target string) {
		mu.Lock()
		got = append(got, target)
		mu.Unlock()
		server, _ := serverOf(context.Background(), target)
		var wg sync.WaitGroup
		wg.Go(func() { all.hold("") })
		perServer.hold(server)
		wg.Wait()
	})
	want := slices.Sorted(slices.Values(targets))
	if slices.Sort(got); !reflect.DeepEqual(got, want) {
		t.Fatalf("called for %d targets, want each of %d once", len(got), len(want))
	}
	if n := all.peak[""]; n > maxProbes {
		t.Errorf("%d in flight, cap %d", n, maxProbes)
	}
	for _, server := range []string{"shared", "unknown"} {
		if n := perServer.peak[server]; n > maxProbesPerServer {
			t.Errorf("%s: %d in flight, cap %d", server, n, maxProbesPerServer)
		}
	}
	forEachTarget(context.Background(), nil, maxProbesPerServer, serverOf, func(string) { t.Error("called for an empty list") })
}

// needWideProbes skips a test of the full width under a low open-file limit.
func needWideProbes(t *testing.T) {
	t.Helper()
	if probeWidth(diagnostics.OpenFileLimit()) < maxProbes {
		t.Skip("low open-file limit")
	}
}

// A low open-file limit keeps the old total of 20.
func TestProbeWidth(t *testing.T) {
	for _, tc := range []struct {
		limit uint64
		known bool
		want  int
	}{{0, false, 128}, {256, true, 20}, {1024, true, 20}, {4096, true, 128}, {^uint64(0), true, 128}} {
		if got := probeWidth(tc.limit, tc.known); got != tc.want {
			t.Errorf("probeWidth(%d, %v) = %d, want %d", tc.limit, tc.known, got, tc.want)
		}
	}
}

func TestForEachTargetWidth(t *testing.T) {
	needWideProbes(t)
	meet := newRendezvous(maxProbes)
	targets := make([]string, maxProbes)
	for i := range targets {
		targets[i] = fmt.Sprintf("h%d", i)
	}
	forEachTarget(context.Background(), targets, maxProbesPerServer,
		func(_ context.Context, target string) (string, bool) { return target, true },
		func(string) { meet.wait() })
	meet.check(t)
}

// A panicking call must surface, not leave the other workers waiting.
func TestForEachTargetPanic(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("panic was swallowed")
		}
	}()
	targets := make([]string, 3*maxProbesPerServer)
	for i := range targets {
		targets[i] = fmt.Sprint(i)
	}
	forEachTarget(context.Background(), targets, maxProbesPerServer,
		func(context.Context, string) (string, bool) { return "one", true },
		func(string) { panic("boom") })
}

// The server is the address a host resolves to, whatever its name or port, and
// the proxy for a proxied target.
func TestProbeServer(t *testing.T) {
	clearProxyEnv(t)
	preflightRunner(t) // starts the dialer
	ctx := context.Background()
	direct := probeServer("")
	for _, target := range []string{"http://127.0.0.1:81/", "https://127.0.0.1/x"} {
		if server, ok := direct(ctx, target); !ok || server != "127.0.0.1" {
			t.Errorf("%s: %q, %v", target, server, ok)
		}
	}
	if server, ok := direct(ctx, "http://127.0.0.2/"); !ok || server != "127.0.0.2" {
		t.Errorf("another address: %q, %v", server, ok)
	}
	if server, ok := direct(ctx, "://"); ok {
		t.Errorf("invalid target has server %q", server)
	}
	proxied := probeServer("http://127.0.0.1:8080")
	a, _ := proxied(ctx, "http://127.0.0.3/")
	b, _ := proxied(ctx, "http://127.0.0.4/")
	if a == "" || a != b {
		t.Errorf("proxied targets have servers %q and %q, want the same", a, b)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if server, ok := direct(cancelled, "http://unresolvable.invalid/"); ok {
		t.Errorf("cancelled lookup returned %q", server)
	}
}

// manyServers starts n servers sharing h, each on its own loopback address.
func manyServers(t *testing.T, n int, h http.HandlerFunc) []string {
	t.Helper()
	urls := make([]string, n)
	for i := range n {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.1.%d:0", i+1))
		if err != nil {
			t.Skipf("no loopback addresses beyond 127.0.0.1: %v", err)
		}
		srv := httptest.NewUnstartedServer(h)
		_ = srv.Listener.Close()
		srv.Listener = ln
		srv.Start()
		t.Cleanup(srv.Close)
		urls[i] = srv.URL + "/"
	}
	return urls
}

// Servers slow to answer are waited for together, and all count as reached.
func TestPreflightProbesServersTogether(t *testing.T) {
	needWideProbes(t)
	clearProxyEnv(t)
	meet := newRendezvous(60)
	targets := manyServers(t, 60, func(http.ResponseWriter, *http.Request) { meet.wait() })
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

// seedAfterPreflight runs the preflight and then the seed phase over targets,
// calling between in the middle.
func seedAfterPreflight(t *testing.T, ctx context.Context, targets []string, between func(), tune func(*types.Options)) *phaseTracker {
	t.Helper()
	r, infra := preflightRunner(t, tune)
	r.options.Targets = targets
	infra.svc = &services.Services{Options: r.options}
	r.inputSource = source.NewTargetSource(targets, nil)
	tracker := &phaseTracker{phase: string(PhaseSeed), start: time.Now()}
	r.currentPhase.Store(tracker)
	o := admissionOutcome(TargetAdmission{Admitted: targets})
	if err := r.runPreflight(context.Background(), infra, targets, &o); err != nil {
		t.Fatal(err)
	}
	if o.State != database.PhasePartial {
		t.Fatalf("preflight outcome = %+v, want some targets down", o)
	}
	between()
	if err := r.seedCLITargets(ctx, infra); err != nil && ctx.Err() == nil {
		t.Fatal(err)
	}
	return tracker
}

// abort drops the connection without an answer: a transport failure.
func abort(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }

// A target that did not answer the preflight keeps its full number of attempts
// in the seed phase, after the live ones; one that has come back is fetched.
func TestSeedRechecksDownTargetsLast(t *testing.T) {
	var mu sync.Mutex
	var log []string
	var recovered atomic.Bool
	serve := func(name string, down func() bool) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			log = append(log, name)
			mu.Unlock()
			if down() {
				abort(w, r)
			}
			_, _ = io.WriteString(w, "<html>ok</html>")
		}))
		t.Cleanup(srv.Close)
		return srv.URL + "/"
	}
	targets := []string{
		serve("dead", func() bool { return true }),
		serve("blip", func() bool { return !recovered.Load() }),
		serve("live", func() bool { return false }),
	}
	tracker := seedAfterPreflight(t, context.Background(), targets, func() {
		mu.Lock()
		log = nil
		mu.Unlock()
		recovered.Store(true)
	}, func(o *types.Options) { o.Retries = 1; o.Concurrency = 1 })

	mu.Lock()
	defer mu.Unlock()
	count := map[string]int{}
	for _, name := range log {
		count[name]++
	}
	// blip: the check that finds it back, then the seed's own fetch.
	if want := map[string]int{"live": 1, "dead": 2, "blip": 2}; !reflect.DeepEqual(count, want) {
		t.Errorf("seed requests = %v, want %v", log, want)
	}
	if len(tracker.reasons) != 0 {
		t.Errorf("seed phase reasons = %v, want none", tracker.reasons)
	}
}

// The recheck is as wide as the preflight, whatever --concurrency is.
func TestSeedRechecksServersTogether(t *testing.T) {
	needWideProbes(t)
	clearProxyEnv(t)
	meet := newRendezvous(60)
	var up atomic.Bool
	targets := manyServers(t, 61, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "127.0.1.61:") {
			return // the live one
		}
		if !up.Load() {
			abort(w, r)
		}
		meet.wait()
	})
	seedAfterPreflight(t, context.Background(), targets, func() { up.Store(true) },
		func(o *types.Options) { o.Concurrency = 4 })
	meet.check(t)
}

// The recheck drops only targets that were asked and failed again. One it could
// not ask (cancelled, or refused by the breaker or the budget) is left to the
// executor, which reports it.
func TestRecheckKeepsItemsNotAsked(t *testing.T) {
	targets := []string{"http://down.example/", "http://cancelled.example/", "http://quarantined.example/"}
	src := &recheckSource{
		InputSource: source.NewTargetSource(targets, nil),
		down:        func(string) bool { return true },
		recheck: func(context.Context, []string) map[string]*preflightProbe {
			return map[string]*preflightProbe{
				targets[0]: {class: vighttp.TransportErrTimeout},
				targets[2]: {class: vighttp.ClassifyTransportError(hosterrors.ErrUnresponsiveHost)},
			}
		},
	}
	var got []string
	for {
		item, err := src.Next(context.Background())
		if errors.Is(err, io.EOF) {
			break
		}
		got = append(got, item.Target)
	}
	if !reflect.DeepEqual(got, targets[1:]) || src.stillDown != 1 {
		t.Errorf("served %v, stillDown %d; want %v and 1", got, src.stillDown, targets[1:])
	}
	budget := vighttp.ClassifyTransportError(&egress.BudgetError{})
	if budget != vighttp.TransportErrOther {
		t.Errorf("a budget refusal has class %q", budget)
	}
}

// The seed never retried a request that was sent and timed out, and its recheck
// does not either; the preflight does.
func TestFetchPreflightTimeoutRetry(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	_, infra := preflightRunner(t, func(o *types.Options) { o.Retries = 1; o.Timeout = 200 * time.Millisecond })
	for retry, want := range map[bool]int64{false: 1, true: 2} {
		hits.Store(0)
		if p := fetchPreflight(context.Background(), infra.httpRequester, srv.URL+"/", retry); p.reached {
			t.Fatal("a silent host counted as reached")
		}
		if got := hits.Load(); got != want {
			t.Errorf("retryTimeouts=%v: %d attempts, want %d", retry, got, want)
		}
	}
}
