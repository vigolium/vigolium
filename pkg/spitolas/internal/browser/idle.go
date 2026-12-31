package browser

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
)

// The settle waits (WaitStable, WaitNetworkIdle, WaitDOMStableBounded) each
// hold for a full quiet window, and the crawl loop stacks several of them after
// every action. idleTracker ends such a wait early, but only on evidence that
// the page has nothing left to do. A page it cannot vouch for gets the full
// wait, so it can shorten a wait and never lengthen one.
//
// "Nothing left to do" means all of:
//   - the document has loaded, and no navigation is running or scheduled
//   - no request is in flight and no WebSocket is open; a long-poll or an
//     event stream therefore keeps the full waits
//   - the page never called setTimeout or setInterval: one that did may still
//     have a timer pending, and there is no way to ask
//   - no animation is running, and there are no iframes, workers or WebRTC
//     connections, whose activity is not visible from here
//   - none of its scripts mentions an API whose later effect nothing reports
//     (see unseenAPIs)
//   - none of that changed, no page script ran and nothing was laid out for
//     idleWindow
//
// Everything is read over CDP and from an isolated world, so no page-visible
// object is patched. The missing-link lookup and the scroll sweep use the same
// evidence.

const (
	// idleWindow is how long the page must have been inert.
	idleWindow = 200 * time.Millisecond
	// idlePoll is the sampling interval while a wait is running.
	idlePoll = 40 * time.Millisecond
	// idleProbeTimeout bounds the one reading taken before a wait starts.
	idleProbeTimeout = 100 * time.Millisecond
	// idleWorld names the isolated world the probe runs in.
	idleWorld = "vgo-idle"
	// unseenAPIs matches, in the source of a page or script, the ways to be called
	// back later that leave no other sign: delays outside the timer sequence,
	// messages from other tabs and from workers in other processes, and work on
	// other threads. Naming one is enough. A name put together at run time is not
	// found.
	unseenAPIs = `postTask|AbortSignal|waitAsync|BroadcastChannel|SharedWorker|serviceWorker|onstorage|\.subtle|WebAssembly|(window|self)\.onmessage|addEventListener\(\s*["'\x60](message|storage)`
	// idleOffThreadShare is the share of one core that the renderer may spend
	// off the main thread (decoding, compression) while idle.
	idleOffThreadShare = 0.5
)

// idleProbeScript reports whether the document is inert. Timer ids are one
// sequence per document, shared by every world, so the id a probe is handed
// tells how many timers the page has created: own counts the probe's.
const idleProbeScript = `(() => {
  const id = setTimeout(() => {}, 0);
  clearTimeout(id);
  globalThis.own = (globalThis.own || 0) + 1;
  return id === own && document.readyState === 'complete' && window.length === 0 &&
    !document.getAnimations().some(a => a.pending || a.playState === 'running');
})()`

// idleSample is one reading of an inert page. While every field stays the same,
// nothing has happened on the page.
type idleSample struct {
	world    proto.RuntimeExecutionContextID // changes with the document
	events   uint64                          // network and navigation events so far
	script   float64                         // seconds of page script run
	layouts  float64
	restyles float64
}

type idleRequest struct {
	loader proto.NetworkLoaderID
	source bool // the response may hold script
}

type idleTracker struct {
	page  *Page
	ended atomic.Bool // the event stream is gone: vouch for nothing

	readMu sync.Mutex // one probe at a time; guards world
	world  proto.RuntimeExecutionContextID

	mu        sync.Mutex
	events    uint64
	loader    proto.NetworkLoaderID              // the current document
	unseen    map[proto.NetworkLoaderID]struct{} // documents that may use unseenAPIs
	inflight  map[proto.NetworkRequestID]idleRequest
	sockets   map[proto.NetworkRequestID]struct{}
	loading   bool // the main frame is loading or about to
	scheduled bool // a refresh is due

	last      idleSample
	since     time.Time // last has held since; zero when the page was not inert
	offThread float64   // off-main-thread CPU seconds at since
}

// trackIdle starts observing the page. It must run before the first
// navigation, or requests already in flight would go unseen.
func (p *Page) trackIdle() {
	if err := (proto.PerformanceEnable{}).Call(p.rodPage); err != nil {
		return // no script or layout counters: keep the full waits
	}
	t := &idleTracker{
		page:     p,
		unseen:   map[proto.NetworkLoaderID]struct{}{},
		inflight: map[proto.NetworkRequestID]idleRequest{},
		sockets:  map[proto.NetworkRequestID]struct{}{},
	}
	main := p.rodPage.FrameID
	// on applies one event under the lock and counts it as activity.
	on := func(apply func()) {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.events++
		apply()
	}
	setLoading := func(frame proto.PageFrameID, loading bool) {
		if frame == main {
			on(func() { t.loading = loading })
		}
	}
	wait := p.rodPage.EachEvent(
		func(e *proto.NetworkRequestWillBeSent) {
			// The page never learns how a beacon ended.
			if e.Type != proto.NetworkResourceTypePing {
				source := e.Type == proto.NetworkResourceTypeDocument || e.Type == proto.NetworkResourceTypeScript
				on(func() { t.inflight[e.RequestID] = idleRequest{e.LoaderID, source} })
			}
		},
		func(e *proto.NetworkLoadingFinished) {
			on(func() {
				r := t.inflight[e.RequestID]
				// One match rules the document out, so the rest go unsearched.
				if _, unseen := t.unseen[r.loader]; r.source && !unseen {
					go t.checkSource(e.RequestID, r.loader) // in flight until checked
				} else {
					delete(t.inflight, e.RequestID)
				}
			})
		},
		func(e *proto.NetworkLoadingFailed) { on(func() { delete(t.inflight, e.RequestID) }) },
		func(e *proto.NetworkWebSocketCreated) { on(func() { t.sockets[e.RequestID] = struct{}{} }) },
		func(e *proto.NetworkWebSocketClosed) { on(func() { delete(t.sockets, e.RequestID) }) },
		func(e *proto.PageFrameRequestedNavigation) { setLoading(e.FrameID, true) },
		func(e *proto.PageFrameScheduledNavigation) {
			if e.FrameID == main {
				on(func() { t.scheduled = true })
			}
		},
		func(e *proto.PageFrameClearedScheduledNavigation) {
			if e.FrameID == main {
				on(func() { t.scheduled = false })
			}
		},
		func(e *proto.PageFrameStartedLoading) { setLoading(e.FrameID, true) },
		func(e *proto.PageFrameStoppedLoading) { setLoading(e.FrameID, false) },
		func(e *proto.PageFrameNavigated) {
			if e.Frame == nil || e.Frame.ID != main {
				return
			}
			// The old document's requests died with it, and their end is not
			// always reported.
			on(func() {
				t.loader = e.Frame.LoaderID
				t.scheduled = false
				clear(t.sockets)
				for id, r := range t.inflight {
					if r.loader != e.Frame.LoaderID {
						delete(t.inflight, id)
					}
				}
			})
		},
	)
	p.idle = t
	go func() {
		wait()
		t.ended.Store(true)
	}()
}

// checkSource ends a document or script request once its source has been
// searched for unseenAPIs. The browser searches its own copy, so nothing is
// requested again and the page cannot tell. A source it no longer has counts as
// a match.
func (t *idleTracker) checkSource(id proto.NetworkRequestID, loader proto.NetworkLoaderID) {
	res, err := proto.NetworkSearchInResponseBody{RequestID: id, Query: unseenAPIs, IsRegex: true, CaseSensitive: true}.Call(t.page.rodPage)
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil || len(res.Result) > 0 {
		t.unseen[loader] = struct{}{}
	}
	t.events++
	delete(t.inflight, id)
}

// touched restarts the quiet window: the crawler has just acted on the page,
// and what the action sets off may not have surfaced yet.
func (p *Page) touched() {
	if p == nil || p.idle == nil {
		return
	}
	p.idle.mu.Lock()
	p.idle.since = time.Time{}
	p.idle.mu.Unlock()
}

// sample takes one reading and reports whether the page has been inert for
// idleWindow.
func (t *idleTracker) sample(ctx context.Context) bool {
	if t.ended.Load() {
		return false
	}
	now := time.Now()
	s, offThread, inert := t.read(ctx)

	t.mu.Lock()
	defer t.mu.Unlock()
	s.events = t.events
	if !inert || t.pending() {
		t.since = time.Time{}
		return false
	}
	quiet := now.Sub(t.since)
	if t.since.IsZero() || s != t.last || offThread-t.offThread > idleOffThreadShare*quiet.Seconds() {
		t.last, t.since, t.offThread = s, now, offThread
		return false
	}
	return quiet >= idleWindow
}

// pending reports whether the events seen so far leave something to come. The
// caller holds mu.
func (t *idleTracker) pending() bool {
	_, unseen := t.unseen[t.loader]
	return unseen || t.loading || t.scheduled || len(t.inflight) > 0 || len(t.sockets) > 0
}

// read probes the document and the renderer's counters. inert is false when the
// page is visibly busy or could not be read.
func (t *idleTracker) read(ctx context.Context) (s idleSample, offThread float64, inert bool) {
	t.readMu.Lock()
	defer t.readMu.Unlock()
	rp := t.page.rodPage.Context(ctx)
	probe := func() bool {
		res, err := proto.RuntimeEvaluate{Expression: idleProbeScript, ContextID: t.world, ReturnByValue: true}.Call(rp)
		if err != nil {
			t.world = 0 // the document is gone
			return false
		}
		return res.ExceptionDetails == nil && res.Result != nil && res.Result.Value.Bool()
	}
	if t.world == 0 {
		w, err := proto.PageCreateIsolatedWorld{FrameID: rp.FrameID, WorldName: idleWorld}.Call(rp)
		if err != nil {
			return s, 0, false
		}
		t.world = w.ExecutionContextID
		// Setting up the command line API, once per document, counts as script
		// time. Have it done now, or the crawler's next evaluation would look like
		// a reaction of the page.
		_, _ = proto.RuntimeEvaluate{Expression: "0", IncludeCommandLineAPI: true}.Call(rp)
	}
	if !probe() {
		return s, 0, false
	}
	res, err := proto.PerformanceGetMetrics{}.Call(rp)
	if err != nil {
		return s, 0, false
	}
	s.world = t.world
	inert = true
	known := 0
	for _, m := range res.Metrics {
		switch m.Name {
		case "ScriptDuration":
			s.script = m.Value
			known++
		case "LayoutCount":
			s.layouts = m.Value
			known++
		case "RecalcStyleCount":
			s.restyles = m.Value
			known++
		case "ProcessTime":
			offThread += m.Value
		case "ThreadTime":
			offThread -= m.Value
		case "WorkerGlobalScopes":
			inert = inert && m.Value == 0
			known++
		case "RTCPeerConnections":
			inert = inert && m.Value == 0
		}
	}
	// A browser without these counters cannot be vouched for.
	return s, offThread, inert && known == 4
}

// expectIdle reports, without asking the page, whether the quiet window has
// already passed as far as is known.
func (t *idleTracker) expectIdle() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.since.IsZero() && t.last.events == t.events && time.Since(t.since) >= idleWindow
}

// sampleWithin is sample, given up on after d: a page too busy to answer is
// not idle.
func (t *idleTracker) sampleWithin(ctx context.Context, d time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	return t.sample(ctx)
}

// watch samples until the page is known to be idle (true) or ctx ends (false).
func (t *idleTracker) watch(ctx context.Context) bool {
	for ctx.Err() == nil {
		if t.sample(ctx) {
			return true
		}
		_ = sleepWithContext(ctx, idlePoll)
	}
	return false
}

// unlessIdle runs a settle wait, cancelling its context as soon as the page is
// known to be idle. It reports whether that is why the wait ended.
func (p *Page) unlessIdle(wait func(ctx context.Context)) bool {
	ctx := p.rodPage.GetContext()
	if p.idle == nil {
		wait(ctx)
		return false
	}
	// Mostly the second and later waits of a stack: nothing has happened since
	// the first one. Only asked when the answer can be yes. Right after an action
	// the wait has to start at once, or it misses the start of the request that
	// the action sets off and no longer waits for its end.
	if p.idle.expectIdle() && p.idle.sampleWithin(ctx, idleProbeTimeout) {
		return true
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	idle := make(chan bool, 1)
	go func() {
		ok := false
		_ = safeRod("idleTracker.watch", func() error {
			// Let the wait subscribe to network events before probing.
			_ = sleepWithContext(ctx, idlePoll/2)
			ok = p.idle.watch(ctx)
			return nil
		})
		idle <- ok
		cancel()
	}()
	wait(ctx)
	cancel()
	return <-idle
}

// ElementXUnlessIdle is ElementX for an element that may well be missing: it
// gives up as soon as the page is known to be idle, when the element can no
// longer appear by itself.
func (p *Page) ElementXUnlessIdle(xpath string) (elem *Element, err error) {
	if !p.unlessIdle(func(ctx context.Context) { elem, err = p.elementX(p.rodPage.Context(ctx), xpath) }) || elem != nil {
		return elem, err
	}
	// It may have appeared since the last look, or there was none.
	return p.elementX(p.rodPage.Sleeper(rod.NotFoundSleeper), xpath)
}

// WatchReactions returns a function that reports whether the page has left
// everything the crawler did since without a reaction: no page script ran, and
// nothing was requested or started. Layout does not count, as scrolling causes
// it. It returns nil unless the page is known to be idle.
func (p *Page) WatchReactions(ctx context.Context) (none func() bool) {
	t := p.idle
	if t == nil || !t.sample(ctx) {
		return nil
	}
	t.mu.Lock()
	before := t.last
	t.mu.Unlock()
	return func() bool {
		s, _, inert := t.read(ctx)
		t.mu.Lock()
		defer t.mu.Unlock()
		return inert && !t.ended.Load() && !t.pending() &&
			s.world == before.world && s.script == before.script && t.events == before.events
	}
}

// Pause sleeps for d, or until ctx ends. It observes the page meanwhile, so a
// settle wait that follows can count this time.
func (p *Page) Pause(ctx context.Context, d time.Duration) error {
	if p.idle != nil {
		bound, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		for bound.Err() == nil {
			p.idle.sample(bound)
			_ = sleepWithContext(bound, idlePoll)
		}
		return ctx.Err()
	}
	return sleepWithContext(ctx, d)
}

// WaitInFlight waits for the requests that are in flight now, at most
// settleCap, and reports whether there were any and all have ended. The settle
// waits only follow requests that start after they do.
func (p *Page) WaitInFlight(ctx context.Context) bool {
	if p.idle == nil || !p.idle.requestsInFlight() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, settleCap)
	defer cancel()
	for p.idle.requestsInFlight() {
		if sleepWithContext(ctx, idlePoll) != nil {
			return false
		}
	}
	return true
}

func (t *idleTracker) requestsInFlight() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.inflight) > 0
}
