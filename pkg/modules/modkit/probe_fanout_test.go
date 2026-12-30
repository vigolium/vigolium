package modkit_test

import (
	"fmt"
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
		want       int64 // 1 + a third of the limit, at most 1 + 16
	}{{1, 1}, {2, 1}, {3, 2}, {10, 4}, {40, 14}, {200, 17}} {
		t.Run(fmt.Sprint(tc.maxPerHost), func(t *testing.T) {
			t.Parallel()
			client, _ := fanoutClient(t, tc.maxPerHost)
			var g gauge
			full := make(chan struct{})
			const n = 60
			var ran [n]atomic.Int64
			res := modkit.FanOutProbes(&modkit.ScanContext{}, client, fanoutHost, n, func(i int, _ *http.Requester) *output.ResultEvent {
				defer g.leave()
				ran[i].Add(1)
				// Hold the first probes until the expected width is in flight, so a
				// sequential loop fails here instead of depending on timing.
				if g.enter() == tc.want && i < int(tc.want) {
					close(full)
				}
				select {
				case <-full:
				case <-time.After(20 * time.Second):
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
			modkit.FanOutProbes(sc, client, fanoutHost, 100, func(int, *http.Requester) *output.ResultEvent {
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
	modkit.FanOutProbes(&modkit.ScanContext{}, client, fanoutHost, 100, func(int, *http.Requester) *output.ResultEvent {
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
	for name, run := range map[string]func(func(int, *http.Requester) *output.ResultEvent){
		"no scan context": func(p func(int, *http.Requester) *output.ResultEvent) {
			modkit.FanOutProbes(nil, client, fanoutHost, 20, p)
		},
		"no client": func(p func(int, *http.Requester) *output.ResultEvent) {
			modkit.FanOutProbes(&modkit.ScanContext{}, nil, fanoutHost, 20, p)
		},
	} {
		var g gauge
		run(func(int, *http.Requester) *output.ResultEvent {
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
		modkit.FanOutProbes(sc, client, fanoutHost, 30, func(i int, _ *http.Requester) *output.ResultEvent {
			if i == 7 {
				panic("boom")
			}
			return nil
		})
	})
}

// Probes a burst got throttled are repeated once the burst is over, and their
// first, discarded attempt does not mark the call as throttled.
func TestFanOutProbesRepeatsThrottled(t *testing.T) {
	t.Parallel()
	client, _ := fanoutClient(t, 40)
	client = client.WithCall(nil, nil)
	const n = 30
	var runs [n]atomic.Int64
	res := modkit.FanOutProbes(&modkit.ScanContext{}, client, fanoutHost, n, func(i int, c *http.Requester) *output.ResultEvent {
		time.Sleep(time.Millisecond)
		if runs[i].Add(1) == 1 && i%10 == 5 {
			c.CallStats().Throttled.Add(1)
			return nil
		}
		return &output.ResultEvent{URL: fmt.Sprint(i)}
	})
	require.Len(t, res, n)
	for i, r := range res {
		assert.Equal(t, fmt.Sprint(i), r.URL)
	}
	assert.Zero(t, client.CallStats().Throttled.Load())
}

// A host that throttles the repeats too gets one of them, not a second pass
// over the whole list, and the call is still reported as throttled.
func TestFanOutProbesStopsRepeatingOnThrottlingHost(t *testing.T) {
	t.Parallel()
	client, _ := fanoutClient(t, 40)
	client = client.WithCall(nil, nil)
	const n = 30
	var runs atomic.Int64
	modkit.FanOutProbes(&modkit.ScanContext{}, client, fanoutHost, n, func(_ int, c *http.Requester) *output.ResultEvent {
		runs.Add(1)
		time.Sleep(time.Millisecond)
		c.CallStats().Throttled.Add(1)
		c.CallStats().TransportErrors.Add(1)
		return nil
	})
	assert.EqualValues(t, n+1, runs.Load())
	assert.EqualValues(t, n, client.CallStats().Throttled.Load())
	assert.EqualValues(t, n, client.CallStats().TransportErrors.Load())
}
