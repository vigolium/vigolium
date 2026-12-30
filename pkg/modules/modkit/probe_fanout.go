package modkit

import (
	"sync/atomic"

	"github.com/sourcegraph/conc"
	"github.com/vigolium/vigolium/pkg/http"
	"github.com/vigolium/vigolium/pkg/output"
)

const (
	// probeFanoutShare is the fraction (1/n) of a host's concurrency limit that
	// path-probe fan-out may add on top of the one request each module call
	// already has in flight. A third leaves most of the host's slots to the other
	// modules, and keeps the queue behind the host limiter shorter than one extra
	// round trip, far below its slot-wait timeout.
	probeFanoutShare = 3
	// maxProbeFanout caps the added probes when --max-per-host is raised.
	maxProbeFanout = 16
)

// FanOutProbes runs probe(0) … probe(n-1), which must be independent of each
// other, and returns their non-nil results in index order — the same slice a
// plain loop would build. Each probe must send through the client it is given.
// Use it for a fixed list of path probes, where on a remote target a sequential
// loop spends its whole time waiting for one response at a time and long lists
// run into the per-module timeout.
//
// One probe is always in flight, as in a loop. Extra ones run only while the
// host has room for them: all calls against host together may add at most a third
// of the concurrency limit the host limiter currently allows it. The limit is
// re-read before every probe, so a host that is backed off (WAF block, 429s, a
// paced CDN edge) is probed more narrowly at once, and --max-per-host 1 or 2 is
// the plain loop. Requests still go through the requester and so through the rate
// limiter, the host slots, the breaker and the request budget; once the call is
// abandoned or cancelled the remaining probes are refused there without a send.
//
// A burst that trips a server's rate limit can use up the requester's transparent
// retries, which one probe at a time would not. Probes throttled in a fanned-out
// call are therefore repeated one by one at the end, until the server throttles
// that as well.
//
// A panic in probe is re-raised on the caller's goroutine.
func FanOutProbes(sc *ScanContext, client *http.Requester, host string, n int, probe func(i int, client *http.Requester) *output.ResultEvent) []*output.ResultEvent {
	found := make([]*output.ResultEvent, n)
	stats := make([]http.CallStats, n)
	extras := sc.probeFanoutExtras(host)

	// done reports each finished probe: true for the call's own lane, false for
	// one that ran on an extra.
	done := make(chan bool, n) // never blocks a finished probe
	ownBusy, fannedOut := false, false
	var wg conc.WaitGroup
	for i := range n {
		own := !ownBusy
		for !own && !takeProbeExtra(extras, client.HostConcurrency(host)) {
			own = <-done
		}
		if own {
			ownBusy = true
		} else {
			fannedOut = true
		}
		wg.Go(func() {
			defer func() {
				if !own {
					extras.Add(-1)
				}
				done <- own
			}()
			found[i] = probe(i, client.WithProbeStats(&stats[i], false))
		})
	}
	wg.Wait()

	repeat := fannedOut
	for i := range n {
		if repeat && found[i] == nil && stats[i].Throttled.Load() > 0 {
			stats[i] = http.CallStats{}
			found[i] = probe(i, client.WithProbeStats(&stats[i], true))
			repeat = stats[i].Throttled.Load() == 0
		}
		client.CallStats().Add(&stats[i])
	}

	results := found[:0]
	for _, r := range found {
		if r != nil {
			results = append(results, r)
		}
	}
	return results
}

// probeFanoutExtras is host's count of extra probes in flight, shared by every
// FanOutProbes call of the scan; nil (no extras) without a scan context.
func (sc *ScanContext) probeFanoutExtras(host string) *atomic.Int64 {
	if sc == nil {
		return nil
	}
	if v, ok := sc.probeExtras.Load(host); ok {
		return v.(*atomic.Int64)
	}
	v, _ := sc.probeExtras.LoadOrStore(host, new(atomic.Int64))
	return v.(*atomic.Int64)
}

// takeProbeExtra claims one extra probe under the host's current concurrency
// limit, reporting false when none is free.
func takeProbeExtra(extras *atomic.Int64, hostLimit int) bool {
	if extras == nil {
		return false
	}
	allowed := int64(min(hostLimit/probeFanoutShare, maxProbeFanout))
	for {
		cur := extras.Load()
		if cur >= allowed {
			return false
		}
		if extras.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}
