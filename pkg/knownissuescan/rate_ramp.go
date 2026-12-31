package knownissuescan

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	nuclei "github.com/projectdiscovery/nuclei/v3/lib"
	nucleiOutput "github.com/projectdiscovery/nuclei/v3/pkg/output"
	"go.uber.org/zap"
)

// rampInterval is how long each rate is held before the next step up. A
// variable so tests can shorten it.
var rampInterval = 10 * time.Second

const (
	// forbiddenRun is how many 403 answers in a row mean the target blocks the
	// scan rather than some paths.
	forbiddenRun = 20
	// blockGrace is how long a target has to unblock the scan after a raised
	// rate was taken back, before a block counts against it again.
	blockGrace = 60 * time.Second
)

// rateRamp raises a rate that pacedFor narrowed back to the configured one.
//
// pacedFor reads the host limiter once, and for a local target that verdict is
// usually the limiter's slow start, which other phases leave behind within some
// hundred clean answers. nuclei's traffic never reaches the limiter, so without
// a ramp the whole phase stays at the slow-start rate.
//
// The rate doubles after each interval in which nuclei's requests were answered
// normally and a fresh probe of every host was clean. The first sign of a block
// or throttle returns it to the narrowed rate for the rest of the phase.
type rateRamp struct {
	edge        Edge
	hosts       map[string]string
	start, full int
	interval    time.Duration
	run         sync.Once

	sent, failed, forbidden atomic.Int64 // since the last check
	forbiddenStreak         atomic.Int64

	mu       sync.Mutex
	limiter  interface{ SetLimit(uint) } // the running pass's
	rate     int
	settled  bool      // a block was seen: no more changes
	tookBack time.Time // when a raised rate was returned to start
}

// newRateRamp returns nil, on which every method is a no-op, when nothing was
// narrowed, when a host was narrowed for cause, or when blocks can't be seen.
func newRateRamp(edge Edge, targets []string, start, full int) *rateRamp {
	if start >= full || edge.Probe == nil || edge.Cautioned == nil {
		return nil
	}
	r := &rateRamp{
		edge: edge, hosts: groupTargetsByHost(targets),
		start: start, full: full, rate: start, interval: rampInterval,
	}
	if r.cautioned() {
		return nil
	}
	return r
}

// attach points the ramp at a new engine, whose templates have not been loaded
// yet, and starts it with the first one. A later pass starts at the rate
// already reached.
func (r *rateRamp) attach(ctx context.Context, ne *nuclei.NucleiEngine) {
	if r == nil {
		return
	}
	opts := ne.GetExecuterOptions()
	if opts.RateLimiter == nil {
		return
	}
	opts.Output = rampWriter{Writer: opts.Output, ramp: r}
	r.mu.Lock()
	r.limiter = opts.RateLimiter
	if r.rate != r.start {
		r.limiter.SetLimit(uint(r.rate))
	}
	r.mu.Unlock()
	r.run.Do(func() { go r.loop(ctx) })
}

func (r *rateRamp) loop(ctx context.Context) {
	tick := time.NewTicker(r.interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if !r.check(ctx) {
				return
			}
		}
	}
}

// check judges the last interval and adjusts the rate. It returns false once
// the rate is settled.
func (r *rateRamp) check(ctx context.Context) bool {
	sent, failed, forbidden := r.sent.Swap(0), r.failed.Swap(0), r.forbidden.Swap(0)
	r.mu.Lock()
	rate, settled := r.rate, r.settled
	r.mu.Unlock()

	switch {
	case settled:
		return false
	case r.cautioned() || forbidden*4 > sent:
		r.backOff("target is filtering or throttling requests")
		return false
	case failed*10 > sent:
		// Not a block, but the host is not keeping up.
		r.setRate(max(rate/2, r.start))
		return true
	case sent == 0 || rate >= r.full:
		return true
	}

	var unanswered atomic.Bool
	probe := func(ctx context.Context, rawURL string) (bool, error) {
		blocked, err := r.edge.Probe(ctx, rawURL)
		if err != nil {
			unanswered.Store(true)
		}
		return blocked, err
	}
	if len(probeHosts(ctx, r.hosts, probe, preflightConcurrency)) > 0 || r.cautioned() {
		r.backOff("probe was blocked or throttled")
		return false
	}
	if !unanswered.Load() {
		r.setRate(min(rate*2, r.full))
	}
	return true
}

// sparingRaisedRate wraps the sentinel's probe. The sentinel ends the phase when
// targets block it; a block the raised rate brought on first takes the rate back
// and gets blockGrace to clear, so the ramp cannot cost the rest of the scan.
func (r *rateRamp) sparingRaisedRate(probe HostProbe) HostProbe {
	if r == nil {
		return probe
	}
	return func(ctx context.Context, rawURL string) (bool, error) {
		blocked, err := probe(ctx, rawURL)
		if blocked {
			r.backOff("probe was blocked")
			r.mu.Lock()
			blocked = r.tookBack.IsZero() || time.Since(r.tookBack) > blockGrace
			r.mu.Unlock()
		}
		return blocked, err
	}
}

func (r *rateRamp) cautioned() bool {
	for host := range r.hosts {
		if r.edge.Cautioned(limiterKey(host)) {
			return true
		}
	}
	return false
}

func (r *rateRamp) setRate(rate int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.settled || rate == r.rate {
		return
	}
	zap.L().Info("KnownIssueScan: adjusting request rate",
		zap.Int("from", r.rate), zap.Int("to", rate), zap.Int("configured", r.full))
	r.rate = rate
	r.limiter.SetLimit(uint(rate))
}

// backOff returns to the narrowed rate for good.
func (r *rateRamp) backOff(reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.settled {
		return
	}
	r.settled = true
	zap.L().Info("KnownIssueScan: staying at the reduced request rate",
		zap.String("reason", reason), zap.Int("from", r.rate), zap.Int("to", r.start))
	if r.rate > r.start {
		r.tookBack = time.Now()
	}
	r.rate = r.start
	if r.limiter == nil {
		return // no engine yet: attach starts it at this rate
	}
	r.limiter.SetLimit(uint(r.start))
}

// rampWriter passes everything to nuclei's writer and shows the ramp how the
// scan's own requests were answered.
type rampWriter struct {
	nucleiOutput.Writer
	ramp *rateRamp
}

func (w rampWriter) Request(templateID, rawURL, requestType string, err error) {
	if requestType == "http" {
		w.ramp.sent.Add(1)
		if err != nil {
			w.ramp.failed.Add(1)
		}
	}
	w.Writer.Request(templateID, rawURL, requestType, err)
}

// RequestStatsLog gets the status and the raw response of every HTTP answer.
func (w rampWriter) RequestStatsLog(statusCode, response string) {
	if statusCode != "403" {
		w.ramp.forbiddenStreak.Store(0)
	}
	switch statusCode {
	case "403":
		w.ramp.forbidden.Add(1)
		if w.ramp.forbiddenStreak.Add(1) == forbiddenRun {
			w.ramp.backOff("target answers every request 403")
		}
	case "429":
		w.ramp.backOff("target answered 429")
	case "503":
		headers, _, _ := strings.Cut(response, "\r\n\r\n")
		if strings.Contains(strings.ToLower(headers), "\nretry-after:") {
			w.ramp.backOff("target answered 503 with Retry-After")
		}
	}
	w.Writer.RequestStatsLog(statusCode, response)
}
