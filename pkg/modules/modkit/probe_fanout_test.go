package modkit_test

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sourcegraph/conc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/core/ratelimit"
	"github.com/vigolium/vigolium/pkg/core/services"
	"github.com/vigolium/vigolium/pkg/http"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/modules/modtest"
	"github.com/vigolium/vigolium/pkg/output"
	"github.com/vigolium/vigolium/pkg/types"
)

const fanoutHost = "fanout.test"

// fanoutClient is a requester whose host limiter allows maxPerHost.
func fanoutClient(t *testing.T, maxPerHost int) (*http.Requester, *ratelimit.HostRateLimiter) {
	t.Helper()
	modtest.Requester(t) // initialises the network dialer NewRequester needs
	limiter := ratelimit.NewHostRateLimiter(ratelimit.HostRateLimiterConfig{MaxPerHost: maxPerHost, WafAutoArm: true})
	t.Cleanup(func() { _ = limiter.Close() })
	opts := types.DefaultOptions()
	opts.MaxPerHost = maxPerHost
	client, err := http.NewRequester(opts, &services.Services{Options: opts, HostLimiter: limiter})
	require.NoError(t, err)
	return client, limiter
}

// gauge tracks how many probes run at once.
type gauge struct{ cur, peak atomic.Int64 }

func (g *gauge) enter() int64 {
	n := g.cur.Add(1)
	for {
		p := g.peak.Load()
		if n <= p || g.peak.CompareAndSwap(p, n) {
			return n
		}
	}
}

func (g *gauge) leave() { g.cur.Add(-1) }

func TestFanOutProbesWidthAndOrder(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		maxPerHost int
		want       int64 // 1 + a third of the limit, at most 1 + 7
	}{{1, 1}, {2, 1}, {3, 2}, {10, 4}, {40, 8}, {200, 8}} {
		t.Run(fmt.Sprint(tc.maxPerHost), func(t *testing.T) {
			t.Parallel()
			client, _ := fanoutClient(t, tc.maxPerHost)
			var g gauge
			full := make(chan struct{})
			var once sync.Once
			const n, widened = 200, 100 // the width is earned well before probe 100
			var ran [n]atomic.Int64
			res := modkit.FanOutProbes(&modkit.ScanContext{}, client, fanoutHost, n, func(i int) *output.ResultEvent {
				defer g.leave()
				ran[i].Add(1)
				// Hold probes until the expected width is in flight, so a loop that
				// never widens fails here instead of depending on timing.
				if cur := g.enter(); i >= widened {
					if cur == tc.want {
						once.Do(func() { close(full) })
					}
					select {
					case <-full:
					case <-time.After(20 * time.Second):
						t.Error("never reached the expected width")
					}
				}
				time.Sleep(time.Duration(n-i) * 20 * time.Microsecond) // later ones finish first
				if i%3 == 0 {
					return nil
				}
				return &output.ResultEvent{URL: fmt.Sprint(i)}
			})
			assert.Equal(t, tc.want, g.peak.Load())
			var want, got []string
			for i := range n {
				assert.EqualValues(t, 1, ran[i].Load(), "probe %d", i)
				if i%3 != 0 {
					want = append(want, fmt.Sprint(i))
				}
			}
			for _, r := range res {
				got = append(got, r.URL)
			}
			assert.Equal(t, want, got)
		})
	}
}

// The extras are the host's, not the call's: many calls against one host
// (sensitive-file discovery runs once per record) must not multiply them.
func TestFanOutProbesSharesExtrasAcrossCalls(t *testing.T) {
	t.Parallel()
	client, _ := fanoutClient(t, 10)
	sc := &modkit.ScanContext{}
	var g gauge
	var wg conc.WaitGroup
	const calls = 5
	for range calls {
		wg.Go(func() {
			modkit.FanOutProbes(sc, client, fanoutHost, 100, func(int) *output.ResultEvent {
				g.enter()
				defer g.leave()
				time.Sleep(200 * time.Microsecond)
				return nil
			})
		})
	}
	wg.Wait()
	assert.LessOrEqual(t, g.peak.Load(), int64(calls+3))
}

func TestFanOutProbesNarrowsWhenHostIsPaced(t *testing.T) {
	t.Parallel()
	client, limiter := fanoutClient(t, 40)
	limiter.PreArm(fanoutHost, "edge") // 40 → 10
	var g gauge
	modkit.FanOutProbes(&modkit.ScanContext{}, client, fanoutHost, 100, func(int) *output.ResultEvent {
		g.enter()
		defer g.leave()
		time.Sleep(200 * time.Microsecond)
		return nil
	})
	assert.LessOrEqual(t, g.peak.Load(), int64(4))
}

func TestFanOutProbesSequentialWithoutScanContextOrLimiter(t *testing.T) {
	t.Parallel()
	client, _ := fanoutClient(t, 40)
	for name, run := range map[string]func(func(int) *output.ResultEvent){
		"no scan context": func(p func(int) *output.ResultEvent) {
			modkit.FanOutProbes(nil, client, fanoutHost, 20, p)
		},
		"no client": func(p func(int) *output.ResultEvent) {
			modkit.FanOutProbes(&modkit.ScanContext{}, nil, fanoutHost, 20, p)
		},
	} {
		var g gauge
		run(func(int) *output.ResultEvent {
			g.enter()
			defer g.leave()
			time.Sleep(100 * time.Microsecond)
			return nil
		})
		assert.EqualValues(t, 1, g.peak.Load(), name)
	}
	assert.Empty(t, modkit.FanOutProbes(nil, client, fanoutHost, 0, nil))
}

// The executor recovers a module's panic on the goroutine that called it; one
// on a probe goroutine must reach it there instead of killing the process.
func TestFanOutProbesPanicReachesCaller(t *testing.T) {
	t.Parallel()
	client, _ := fanoutClient(t, 40)
	sc := &modkit.ScanContext{}
	assert.Panics(t, func() {
		modkit.FanOutProbes(sc, client, fanoutHost, 30, func(i int) *output.ResultEvent {
			if i == 7 {
				panic("boom")
			}
			return nil
		})
	})
}

// The fan-out earns its width: the first probes run alone.
func TestFanOutProbesStartsSequential(t *testing.T) {
	t.Parallel()
	client, _ := fanoutClient(t, 40)
	var g gauge
	modkit.FanOutProbes(&modkit.ScanContext{}, client, fanoutHost, 10, func(int) *output.ResultEvent {
		g.enter()
		defer g.leave()
		time.Sleep(time.Millisecond)
		return nil
	})
	assert.EqualValues(t, 1, g.peak.Load())
}

// The first distress ends the fan-out against the host for later calls too, and
// the probes it cost are repeated once each.
func TestFanOutProbesStopsOnDistressAndRepeats(t *testing.T) {
	t.Parallel()
	client, _ := fanoutClient(t, 40)
	client = client.WithCall(nil, nil)
	sc := &modkit.ScanContext{}
	const n, bad = 200, 100
	var g, after gauge
	var runs [n]atomic.Int64
	res := modkit.FanOutProbes(sc, client, fanoutHost, n, func(i int) *output.ResultEvent {
		// Extras in flight when it happens may still finish, hence the margin.
		if i > bad+20 && runs[i].Load() == 0 {
			after.enter()
			defer after.leave()
		}
		g.enter()
		defer g.leave()
		time.Sleep(time.Millisecond)
		if runs[i].Add(1) == 1 && i == bad {
			client.CallStats().Distress.Add(1)
			return nil
		}
		return &output.ResultEvent{URL: fmt.Sprint(i)}
	})
	require.Len(t, res, n)
	for i, r := range res {
		assert.Equal(t, fmt.Sprint(i), r.URL)
	}
	assert.EqualValues(t, 2, runs[bad].Load())
	assert.Greater(t, g.peak.Load(), int64(1))
	assert.EqualValues(t, 1, after.peak.Load())

	var later gauge
	modkit.FanOutProbes(sc, client, fanoutHost, n, func(int) *output.ResultEvent {
		later.enter()
		defer later.leave()
		time.Sleep(50 * time.Microsecond)
		return nil
	})
	assert.EqualValues(t, 1, later.peak.Load())
}

// A host that refuses the repeats too is sent one such for the whole scan, not a
// second pass over the list, and one that never fanned out gets none.
func TestFanOutProbesBoundsRepeats(t *testing.T) {
	t.Parallel()
	client, _ := fanoutClient(t, 40)
	client = client.WithCall(nil, nil)
	const n = 100
	run := func(sc *modkit.ScanContext, healthy int) int64 {
		var runs atomic.Int64
		modkit.FanOutProbes(sc, client, fanoutHost, n, func(i int) *output.ResultEvent {
			runs.Add(1)
			time.Sleep(100 * time.Microsecond)
			if i >= healthy {
				client.CallStats().Distress.Add(1)
			}
			return nil
		})
		return runs.Load()
	}
	sc := &modkit.ScanContext{}
	// One refused repeat, plus the clean probes in flight beside the first distress.
	first := run(sc, 50)
	assert.Greater(t, first, int64(n))
	assert.LessOrEqual(t, first, int64(n+8))
	assert.EqualValues(t, n, run(sc, 0))
	assert.EqualValues(t, n, run(&modkit.ScanContext{}, 0))
}
