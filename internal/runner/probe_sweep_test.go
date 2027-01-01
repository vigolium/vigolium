package runner

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/types"
	"github.com/vigolium/vigolium/pkg/work"
)

func testProbeSweep(t *testing.T, targets ...string) *probeSweep {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	r := &Runner{options: &types.Options{Targets: targets}}
	return r.newProbeSweep(ctx, "scan", 4, probeTargets{urls: targets})
}

func nextItem(t *testing.T, s *probeSweep) *work.WorkItem {
	t.Helper()
	item, err := s.Next(s.ctx)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	return item
}

// A failed target comes back once, after every other one, and the source ends
// only when nothing it handed out can still come back.
func TestProbeSweepRetriesLate(t *testing.T) {
	s := testProbeSweep(t, "http://127.0.0.1:1/", "http://127.0.0.1:2/", "http://127.0.0.1:3/")
	first := nextItem(t, s)
	if !s.RetryLater(first, errors.New("timeout")) {
		t.Fatal("first failure not deferred")
	}
	failed := time.Now()
	first.Complete()
	second, third := nextItem(t, s), nextItem(t, s)
	if second.Attempt != 0 || third.Attempt != 0 {
		t.Fatal("a retry overtook a first attempt")
	}
	second.Complete()

	again := nextItem(t, s)
	if again.Target != first.Target || again.Attempt != 1 {
		t.Fatalf("got %s attempt %d, want %s attempt 1", again.Target, again.Attempt, first.Target)
	}
	if waited := time.Since(failed); waited < probeRetryPause {
		t.Errorf("retried after %s, want at least %s", waited, probeRetryPause)
	}
	if s.RetryLater(again, errors.New("timeout")) {
		t.Error("deferred past the retry budget")
	}
	again.Complete()

	time.AfterFunc(50*time.Millisecond, third.Complete)
	if _, err := s.Next(s.ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("Next = %v, want EOF", err)
	}
	if s.open != 0 {
		t.Errorf("EOF with %d items open", s.open)
	}
}

// A run that stops consuming (budget spent, scan stopped) must not leave finish
// waiting for a target nobody will take.
func TestProbeSweepFinishWithoutConsumer(t *testing.T) {
	s := testProbeSweep(t, "http://127.0.0.1:1/", "http://127.0.0.1:2/")
	done := make(chan struct{})
	go func() { s.finish(4); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("finish hangs")
	}
}

func TestProbeSweepSkipsSchemelessTargetWithoutPort(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	live, dead := "http"+strings.TrimPrefix(srv.URL, "https"), "http://127.0.0.1:1"
	s := &Runner{options: &types.Options{
		Targets:              []string{live, dead},
		TargetsSchemeAssumed: map[string]struct{}{live: {}, dead: {}},
	}}
	sweep := s.newProbeSweep(t.Context(), "scan", 1, probeTargets{urls: s.options.Targets, guessed: s.options.TargetsSchemeAssumed})
	item := nextItem(t, sweep)
	if item.Target != srv.URL {
		t.Errorf("target = %q, want %q", item.Target, srv.URL)
	}
	item.Complete()
	if _, err := sweep.Next(t.Context()); !errors.Is(err, io.EOF) {
		t.Fatalf("Next = %v, want EOF", err)
	}
	if sweep.skipped() != 1 || len(sweep.dead) != 1 || sweep.schemes[sweepClosed] != 1 {
		t.Errorf("skipped=%d dead=%v schemes=%v", sweep.skipped(), sweep.dead, sweep.schemes)
	}
}

func TestProbeOnlyConcurrency(t *testing.T) {
	for _, v := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(v, "")
	}
	resolve := func(edit func(*config.Settings, *types.Options, *ExplicitPace)) (int, int) {
		t.Helper()
		settings, opts, explicit := config.DefaultSettings(), types.DefaultOptions(), ExplicitPace{}
		opts.OnlyPhase = "probe"
		edit(settings, opts, &explicit)
		if err := ApplyNativePhaseSelection(opts, nil); err != nil {
			t.Fatal(err)
		}
		if err := ApplyScanPace(settings, opts, explicit); err != nil {
			t.Fatal(err)
		}
		return opts.Concurrency, settings.ScanningPace.ResolvePhase(probePhaseName).Concurrency
	}
	for name, tc := range map[string]struct {
		edit func(*config.Settings, *types.Options, *ExplicitPace)
		low  int
		high int
	}{
		"default":   {func(*config.Settings, *types.Options, *ExplicitPace) {}, types.DefaultConcurrency + 1, probeSweepConcurrency},
		"behind -x": {func(_ *config.Settings, o *types.Options, _ *ExplicitPace) { o.ProxyURL = "http://127.0.0.1:8080" }, types.DefaultConcurrency + 1, probeProxiedConcurrency},
		"-c 25": {func(_ *config.Settings, o *types.Options, e *ExplicitPace) {
			o.Concurrency, e.Concurrency = types.DefaultConcurrency, true
		}, types.DefaultConcurrency, types.DefaultConcurrency},
		"config": {func(s *config.Settings, _ *types.Options, _ *ExplicitPace) { s.ScanningPace.Concurrency = 7 }, 7, 7},
		"wider scan": {func(_ *config.Settings, o *types.Options, _ *ExplicitPace) { o.OnlyPhase = "probe,discovery" },
			types.DefaultConcurrency, types.DefaultConcurrency},
	} {
		got, shown := resolve(tc.edit)
		if got < tc.low || got > tc.high {
			t.Errorf("%s: concurrency = %d, want %d to %d", name, got, tc.low, tc.high)
		}
		if name != "-c 25" && shown != got {
			t.Errorf("%s: the plan shows %d, the phase uses %d", name, shown, got)
		}
	}
}

// A target added while the sweep runs is sent in it, and only if it listens.
func TestProbeSweepAlso(t *testing.T) {
	s := testProbeSweep(t, "http://127.0.0.1:1/")
	first := nextItem(t, s)
	s.Also("https://127.0.0.1:2", func(context.Context) bool { time.Sleep(50 * time.Millisecond); return true })
	s.Also("https://127.0.0.1:3", func(context.Context) bool { return false })
	first.Complete()
	if got := nextItem(t, s); got.Target != "https://127.0.0.1:2" {
		t.Fatalf("got %s", got.Target)
	} else {
		got.Complete()
	}
	if _, err := s.Next(s.ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("err = %v, want EOF", err)
	}
	s.finish(1)
	if got := s.requested(); len(got) != 2 || s.also != 1 {
		t.Errorf("requested %v, also %d", got, s.also)
	}
}
