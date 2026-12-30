package modkit

import (
	"sync"
	"time"

	"github.com/sourcegraph/conc"
	"github.com/vigolium/vigolium/pkg/http"
	"github.com/vigolium/vigolium/pkg/output"
)

const (
	// maxExtraProbes is how many path probes may run against one host on top of
	// the one each module call always has in flight.
	maxExtraProbes = 7
	// extraProbeShare is the fraction (1/n) of the host's current concurrency
	// limit the extra probes may use, so a paced host is probed more narrowly.
	extraProbeShare = 3
	// widenAfterHealthy is how many clean probes earn one more extra.
	widenAfterHealthy = 10
	// probeRepeatPause precedes the repeats of probes lost to a burst. It lets a
	// per-second limit reset and outlives the request cache, which may still hold
	// the refusals.
	probeRepeatPause = time.Second
)

// probeLanes is the fan-out state of one host.
type probeLanes struct {
	mu       sync.Mutex
	inUse    int  // extra probes in flight
	width    int  // extra probes earned so far
	healthy  int  // clean probes since width last grew
	fanned   bool // an extra has run
	stopped  bool // the host showed distress: no extras for the rest of the scan
	noRepeat bool // a repeat met distress too: the host refuses one at a time as well
}

// FanOutProbes runs probe(0) … probe(n-1), which must be independent of each
// other, and returns their non-nil results in index order — the same slice a
// plain loop would build. Use it for a fixed list of path probes sent through
// client, where a sequential loop spends its time waiting for one response at a
// time and a long list runs into the per-module timeout on a remote target.
//
// It starts as that loop and widens by one probe at a time while the host
// answers cleanly, up to maxExtraProbes for all calls against host together. The
// first sign of distress (429, 503, WAF block, reset or timeout) ends the
// fan-out against host for the rest of the scan, leaving the plain loop. Probes
// that ran into it without a result are repeated one by one at the end, until a
// repeat meets distress as well, so that a burst costs no findings.
//
// A panic in probe is re-raised on the caller's goroutine.
func FanOutProbes(sc *ScanContext, client *http.Requester, host string, n int, probe func(i int) *output.ResultEvent) []*output.ResultEvent {
	lanes := sc.probeLanesFor(host)
	found := make([]*output.ResultEvent, n)
	suspect := make([]bool, n) // ran while the call met distress
	// done reports each finished probe: true for the call's own lane, false for
	// an extra. Buffered, so a finished probe never blocks.
	done := make(chan bool, n)
	ownBusy := false
	var wg conc.WaitGroup
	for i := range n {
		own := !ownBusy
		for !own && !lanes.take(client.HostConcurrency(host)) {
			own = <-done
		}
		ownBusy = true
		wg.Go(func() {
			defer func() {
				if !own {
					lanes.release()
				}
				done <- own
			}()
			before := distressOf(client)
			found[i] = probe(i)
			suspect[i] = distressOf(client) > before
			lanes.note(suspect[i])
		})
	}
	wg.Wait()

	paused := false
	for i := range n {
		if !suspect[i] || found[i] != nil || !lanes.mayRepeat() {
			continue
		}
		if !paused {
			paused = true
			time.Sleep(probeRepeatPause)
		}
		before := distressOf(client)
		found[i] = probe(i)
		if distressOf(client) > before {
			lanes.stopRepeating()
		}
	}

	results := found[:0]
	for _, r := range found {
		if r != nil {
			results = append(results, r)
		}
	}
	return results
}

// probeLanesFor is host's fan-out state, nil (a plain loop) without a scan context.
func (sc *ScanContext) probeLanesFor(host string) *probeLanes {
	if sc == nil {
		return nil
	}
	v, _ := sc.probeLanes.LoadOrStore(host, &probeLanes{})
	return v.(*probeLanes)
}

// take claims an extra probe, reporting false when the host has none free.
func (l *probeLanes) take(hostLimit int) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped || l.inUse >= min(l.width, hostLimit/extraProbeShare) {
		return false
	}
	l.inUse++
	l.fanned = true
	return true
}

func (l *probeLanes) release() {
	l.mu.Lock()
	l.inUse--
	l.mu.Unlock()
}

// note records a finished probe and whether its call met distress meanwhile.
func (l *probeLanes) note(distressed bool) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if distressed {
		l.stopped = true
		return
	}
	if l.healthy++; l.healthy >= widenAfterHealthy && l.width < maxExtraProbes {
		l.healthy = 0
		l.width++
	}
}

// mayRepeat reports whether a probe lost to distress is worth repeating: only
// once extras have run, since a plain loop never repeats.
func (l *probeLanes) mayRepeat() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.fanned && !l.noRepeat
}

func (l *probeLanes) stopRepeating() {
	l.mu.Lock()
	l.noRepeat = true
	l.mu.Unlock()
}

func distressOf(client *http.Requester) int64 {
	if cs := client.CallStats(); cs != nil {
		return cs.Distress.Load()
	}
	return 0
}
