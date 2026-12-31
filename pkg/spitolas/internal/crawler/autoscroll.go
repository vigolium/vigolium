package crawler

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/browser"
	"go.uber.org/zap"
)

// autoScrollMaxSteps / autoScrollStepMs bound the in-page scroll sweep: step down
// by a viewport at a time, pausing between steps so each section's lazy fetch can
// fire before the next scroll. ~20 viewports covers a long content landing.
const (
	autoScrollMaxSteps = 20
	autoScrollStepMs   = 400
)

// autoScrollTimeout bounds the whole in-page scroll eval so a pathological page
// (e.g. one whose scrollHeight keeps growing) cannot stall the crawl.
const autoScrollTimeout = 20 * time.Second

// autoScrollScript scrolls the window down a viewport at a time to the bottom
// (then back to the top), dispatching a scroll event each step and pausing so
// IntersectionObserver-gated content and scroll-triggered data fetches have time
// to fire. It also nudges the innermost scrollable container, since some apps
// scroll an element rather than the window. %d is max steps, %d is the per-step
// pause in ms, and the last two are the steps already taken and the offset they
// reached (0, 0 for a whole sweep). No backticks: embedded as a Go raw string.
const autoScrollScript = `(async () => {
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const maxSteps = %d, stepMs = %d;
  const docH = () => Math.max(
    document.body ? document.body.scrollHeight : 0,
    document.documentElement ? document.documentElement.scrollHeight : 0,
    window.innerHeight);
  // Largest scrollable element (some SPAs scroll a container, not the window).
  let container = null, best = 0;
  try {
    for (const el of document.querySelectorAll('*')) {
      const ov = getComputedStyle(el).overflowY;
      if ((ov === 'auto' || ov === 'scroll') && el.scrollHeight - el.clientHeight > best) {
        best = el.scrollHeight - el.clientHeight; container = el;
      }
    }
  } catch (e) {}
  let steps = %d, y = %d;
  while (steps < maxSteps) {
    const prev = window.scrollY;
    y = Math.min(y + window.innerHeight, docH());
    window.scrollTo(0, y);
    if (container) { try { container.scrollTop = Math.min(container.scrollTop + container.clientHeight, container.scrollHeight); } catch (e) {} }
    try { window.dispatchEvent(new Event('scroll')); } catch (e) {}
    await sleep(stepMs);
    steps++;
    if (y >= docH() - window.innerHeight && window.scrollY <= prev) break; // reached the bottom
  }
  window.scrollTo(0, 0);
  return steps;
})()`

// quickScrollPause is the pause after a quick step has rendered, for the
// callbacks and requests of that frame to show.
const quickScrollPause = 40 * time.Millisecond

// quickScrollScript reports whether a sweep can only do what quickScrollStepScript
// does and show how the page reacts: no container that autoScrollScript would
// scroll as well, no lazy media, which the browser may fetch late, and a tab
// that renders frames.
const quickScrollScript = `(() => {
  if (document.hidden || document.querySelector('[loading=lazy]')) return false;
  for (const el of document.querySelectorAll('*')) {
    if (el.scrollHeight > el.clientHeight) {
      const ov = getComputedStyle(el).overflowY;
      if (ov === 'auto' || ov === 'scroll') return false;
    }
  }
  return true;
})()`

// quickScrollStepScript is one window step of autoScrollScript, returning after
// two rendered frames instead of a fixed pause. The frames are awaited through
// an empty animation: a timer or a frame callback would count as page script
// activity, which is what the caller is watching for. %d is the offset the
// previous step reached. Returns JSON quickScrollStep; "at" is false when the
// window did not get there (smooth scrolling). No backticks: Go raw string.
const quickScrollStepScript = `(async () => {
  const docH = () => Math.max(
    document.body ? document.body.scrollHeight : 0,
    document.documentElement ? document.documentElement.scrollHeight : 0,
    window.innerHeight);
  const prev = window.scrollY, y = Math.min(%d + window.innerHeight, docH());
  window.scrollTo(0, y);
  try { window.dispatchEvent(new Event('scroll')); } catch (e) {}
  for (let i = 0; i < 2; i++) {
    const frame = new Animation(new KeyframeEffect(null, null, 1));
    frame.play();
    await frame.finished;
  }
  const end = docH() - window.innerHeight;
  return JSON.stringify({y: y, at: Math.abs(window.scrollY - Math.min(y, end)) <= 2, done: y >= end && window.scrollY <= prev});
})()`

type quickScrollStep struct {
	Y    float64 `json:"y"`
	At   bool    `json:"at"`
	Done bool    `json:"done"`
}

// quickScroll sweeps an idle page without the fixed pause per step, which on a
// tall page of plain content was most of the cost of a new state. It stops at
// the first step the page reacts to, or that it is unsure about, so
// autoScrollScript can carry on from there at full pace: the steps before it
// provably caused nothing. The last step always gets the full pause. Returns the
// steps taken, the offset reached, and whether the sweep is complete.
func (c *Crawler) quickScroll(ctx context.Context, page *browser.Page) (steps, y int, done bool) {
	const pause = autoScrollStepMs * time.Millisecond
	noReaction := page.WatchReactions(ctx)
	if noReaction == nil {
		return 0, 0, false
	}
	if ok, err := page.EvalReadOnly(quickScrollScript); err != nil || ok != true {
		return 0, 0, false
	}
	for steps < autoScrollMaxSteps {
		raw, err := page.EvalAwait(fmt.Sprintf(quickScrollStepScript, y), 2*pause)
		s, _ := raw.(string)
		var st quickScrollStep
		if err != nil || json.Unmarshal([]byte(s), &st) != nil {
			return steps, y, false // take this step again, at full pace
		}
		steps, y = steps+1, int(st.Y)
		last := st.Done || steps == autoScrollMaxSteps
		wait := quickScrollPause
		if last {
			wait = pause
		}
		if sleepWithContext(ctx, wait) != nil {
			return steps, y, true // cancelled: nothing more to do
		}
		if !st.At || !noReaction() {
			_ = sleepWithContext(ctx, pause)
			return steps, y, false
		}
		if last {
			break
		}
	}
	_, _ = page.Eval("window.scrollTo(0, 0)")
	return steps, y, true
}

// scrollToLoadContent scrolls the page through its height so content/assets that
// load lazily on scroll are requested and captured, then waits for the resulting
// fetches to settle. Best-effort: any failure is logged at debug and the crawl
// continues. Bounded by autoScrollTimeout (eval) and SPASettleTimeout (settle).
func (c *Crawler) scrollToLoadContent(ctx context.Context, page *browser.Page) {
	if page == nil || c.config == nil || !c.config.AutoScroll {
		return
	}
	if ctx.Err() != nil {
		return
	}
	quick, y, done := c.quickScroll(ctx, page)
	var steps any = quick
	if !done {
		var err error
		script := fmt.Sprintf(autoScrollScript, autoScrollMaxSteps, autoScrollStepMs, quick, y)
		if steps, err = page.EvalAwait(script, autoScrollTimeout); err != nil {
			zap.L().Debug("Auto-scroll failed", zap.Error(err))
			return
		}
	}
	zap.L().Debug("Auto-scrolled page to trigger lazy content", zap.Any("steps", steps), zap.Int("quick_steps", quick))

	// Let the fetches and images the scroll triggered land in the network capture.
	page.WaitNetworkIdle(c.config.DOMStableTime, c.config.SPASettleTimeout)
}

// pageBelowFoldScript reports whether the page has content below the initial
// viewport (taller than the fold) OR carries lazy-load markers — either means a
// scroll sweep can still reveal content/assets. A page that fits on screen with
// no lazy markers has nothing to reveal, so the caller can skip the scroll.
const pageBelowFoldScript = `(function(){
  var d = document.documentElement, b = document.body;
  var h = Math.max(d ? d.scrollHeight : 0, b ? b.scrollHeight : 0);
  if (h > window.innerHeight + 64) return true;
  return !!document.querySelector('[loading=lazy],[data-src],[data-lazy],[data-bg],[data-background]');
})()`

// settleNewState gives a newly discovered SPA state the same lazy-content
// treatment the index page gets, but proportional to the work there is to do: it
// lets the route change's bootstrap XHRs quiesce and only pays the scroll sweep
// when the state actually has content below the fold or lazy markers. Without
// this, states reached mid-crawl captured only their above-the-fold shell,
// missing lazy routes and infinite-scroll data deeper in the app.
//
// alreadySettled skips the quiesce leg. The snapshot that admitted this state is
// taken behind its own settle (settleBeforeCapture), and on a navigating action
// that runs moments earlier — repeating it here would pay a second multi-second
// wait over a page that has not been touched since. The scroll sweep is still
// worth doing either way: it is what triggers the lazy loads, and no settle
// implies it.
func (c *Crawler) settleNewState(ctx context.Context, page *browser.Page, alreadySettled bool) {
	if page == nil || c.config == nil || ctx.Err() != nil {
		return
	}
	if !alreadySettled {
		c.settleSPA(ctx, page)
	}
	if !c.config.AutoScroll || ctx.Err() != nil {
		return
	}
	val, err := page.EvalReadOnly(pageBelowFoldScript)
	if err != nil {
		return
	}
	if below, _ := val.(bool); below {
		c.scrollToLoadContent(ctx, page)
	}
}
