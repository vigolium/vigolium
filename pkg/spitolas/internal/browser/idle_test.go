package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/config"
)

// newIdleTestPage opens a browser on a server that answers /slow after 1.5s,
// /hang and /events never, and every other path with body(path).
func newIdleTestPage(t *testing.T, body func(path string) string) (*Page, string) {
	t.Helper()
	if testing.Short() {
		t.Skip("launches a real browser")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			select {
			case <-time.After(1500 * time.Millisecond):
			case <-r.Context().Done():
			}
			return
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, ": open\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		case "/hang":
			<-r.Context().Done()
			return
		case "/refresh":
			w.Header().Set("Refresh", "2; url=/plain")
		case "/csp":
			w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<!doctype html><html><body>"+body(r.URL.Path)+"</body></html>")
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(srv.CloseClientConnections)
	cfg, err := config.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Headless = true
	b, err := New(cfg)
	if err != nil {
		t.Skipf("no usable browser in this environment: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	page, err := b.NewPage()
	if err != nil {
		t.Fatal(err)
	}
	return page, srv.URL
}

// becomesIdle samples the page for d and reports whether it was ever found idle.
func becomesIdle(page *Page, d time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return page.idle.watch(ctx)
}

// Every way a page can still change by itself must keep the full settle waits.
func TestIdleTracker(t *testing.T) {
	const click = `<button id=go>go</button><div id=box>box</div><script>go.onclick = () => { %s }</script>`
	cases := []struct {
		name string
		body string
		idle bool
	}{
		{"plain", `<a href=/x>x</a>`, true},
		{"csp", `<p>strict policy, scripts off</p>`, true},
		{"sync-script", `<p id=p></p><script>p.textContent = 'x'</script>`, true},
		{"clicked-sync", fmt.Sprintf(click, `box.textContent = 'x'`), true},
		{"fragment", `<a id=go href="#x">x</a>`, true},
		{"javascript", `<a id=go href="javascript:void 0">x</a>`, true},
		{"pushstate", fmt.Sprintf(click, `history.pushState({}, '', '/other')`), true},
		{"beacon", `<script>navigator.sendBeacon('/hang')</script>`, true},
		{"timer", `<script>setTimeout(() => {}, 1e5)</script>`, false},
		{"clicked-timer", fmt.Sprintf(click, `setTimeout(() => {}, 900)`), false},
		{"timer-string", `<script>setTimeout('1', 1e5)</script>`, false},
		{"interval", `<script>setInterval(() => {}, 1e5)</script>`, false},
		// Replacing setTimeout, or borrowing a clean one, hides nothing.
		{"timer-patched", `<script>const st = setTimeout; window.setTimeout = f => st.call(window, f, 1e5); setTimeout(() => {})</script>`, false},
		{"timer-frozen", `<script>Object.freeze(window.document); setTimeout(() => {}, 1e5); clearTimeout = null</script>`, false},
		{"fetch-slow", fmt.Sprintf(click, `fetch('/slow')`), false},
		{"xhr-slow", fmt.Sprintf(click, `const x = new XMLHttpRequest(); x.open('GET', '/slow'); x.send()`), false},
		{"image-slow", fmt.Sprintf(click, `new Image().src = '/slow'`), false},
		{"long-poll", `<script>fetch('/hang')</script>`, false},
		{"event-stream", `<script>new EventSource('/events')</script>`, false},
		{"websocket", `<script>new WebSocket(location.href.replace('http', 'ws').replace('websocket', 'hang'))</script>`, false},
		{"iframe", `<iframe srcdoc="<script>setTimeout(() => {}, 1e5)</script>"></iframe>`, false},
		{"transition", fmt.Sprintf(click, `box.style.transition = 'opacity .9s'; box.offsetWidth; box.style.opacity = '0'`), false},
		{"animation", `<style>@keyframes k { to { opacity: 0 } } p { animation: k 1s infinite }</style><p>x</p>`, false},
		{"raf-loop", `<script>const f = () => requestAnimationFrame(f); f()</script>`, false},
		{"message-loop", `<script>const c = new MessageChannel(); c.port1.onmessage = () => c.port2.postMessage(1); c.port2.postMessage(1)</script>`, false},
		{"meta-refresh", `<meta http-equiv=refresh content="2; url=/plain">`, false},
		{"refresh", `<p>header refresh</p>`, false},
		{"webcrypto", `<script>crypto.subtle.importKey('raw', new Uint8Array(3), 'PBKDF2', false, ['deriveBits']).then(k =>
			crypto.subtle.deriveBits({name: 'PBKDF2', salt: new Uint8Array(8), iterations: 2e7, hash: 'SHA-512'}, k, 256))</script>`, false},
		// Last: the renderer counts a worker until its next garbage collection.
		{"worker", `<script>new Worker(URL.createObjectURL(new Blob(['setTimeout(() => postMessage(1), 1e5)'])))</script>`, false},
	}
	page, base := newIdleTestPage(t, func(path string) string {
		for _, c := range cases {
			if path == "/"+c.name {
				return c.body
			}
		}
		return ""
	})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := page.Navigate(base + "/" + c.name); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(c.body, "id=go") {
				if !becomesIdle(page, 5*time.Second) {
					t.Fatal("not idle before the click")
				}
				el, err := page.Element("#go")
				if err != nil {
					t.Fatal(err)
				}
				if err := el.Click(); err != nil {
					t.Fatal(err)
				}
				if page.idle.sample(context.Background()) {
					t.Error("idle right after a click: the quiet window was not restarted")
				}
			}
			within := 700 * time.Millisecond
			if c.idle {
				within = 5 * time.Second
			}
			if got := becomesIdle(page, within); got != c.idle {
				t.Errorf("idle = %v, want %v", got, c.idle)
			}
		})
	}
}

// Once a page is known to be idle, the rest of a stack of settle waits costs a
// probe each. A page with a pending timer pays every window in full.
func TestSettleWaits_StackCollapsesOnIdlePageOnly(t *testing.T) {
	page, base := newIdleTestPage(t, func(path string) string {
		if path == "/timer" {
			return `<script>setTimeout(() => {}, 1e5)</script>`
		}
		return `<p>static</p>`
	})
	stack := func(path string) time.Duration {
		if err := page.Navigate(base + path); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := page.WaitStable(500 * time.Millisecond); err != nil {
			t.Fatal(err)
		}
		page.WaitNetworkIdle(500*time.Millisecond, 5*time.Second)
		page.WaitDOMStableBounded(500*time.Millisecond, 0.05, 5*time.Second)
		return time.Since(start)
	}
	if d := stack("/static"); d >= 1500*time.Millisecond {
		t.Errorf("three waits on an idle page took %v, want well under their 1.5s of windows", d)
	}
	if d := stack("/timer"); d < 1500*time.Millisecond {
		t.Errorf("three waits on a page with a timer took %v, want the full 1.5s", d)
	}
}

// The probe must leave nothing a page can find.
func TestIdleProbe_LeavesNoTraceInThePage(t *testing.T) {
	page, base := newIdleTestPage(t, func(string) string {
		return `<script>window.before = Object.getOwnPropertyNames(window).length; window.st = setTimeout</script>`
	})
	if err := page.Navigate(base + "/"); err != nil {
		t.Fatal(err)
	}
	if !becomesIdle(page, 5*time.Second) {
		t.Fatal("page never became idle")
	}
	got, err := page.EvalWithArgs(`() => JSON.stringify([Object.getOwnPropertyNames(window).length - before, typeof own, st === setTimeout,
		Function.prototype.toString.call(setTimeout).includes('[native code]')])`)
	if err != nil {
		t.Fatal(err)
	}
	// "before" and "st" themselves are added after the count.
	if got != `[2,"undefined",true,true]` {
		t.Errorf("page sees %v", got)
	}
}

// A settle that directly follows a click may see the request the click sets off
// and wait for its end, but only if it starts listening at once. So the page is
// not probed first then: expectIdle must say no without asking it.
func TestExpectIdle_NotAfterAnAction(t *testing.T) {
	page, base := newIdleTestPage(t, func(string) string { return `<button id=go>go</button>` })
	if err := page.Navigate(base + "/"); err != nil {
		t.Fatal(err)
	}
	actions := map[string]func() error{
		"click": func() error {
			el, err := page.Element("#go")
			if err != nil {
				return err
			}
			return el.Click()
		},
		"eval":  func() error { _, err := page.Eval(`go.click()`); return err },
		"await": func() error { _, err := page.EvalAwait(`Promise.resolve(1)`, time.Second); return err },
	}
	for name, act := range actions {
		if !becomesIdle(page, 5*time.Second) {
			t.Fatalf("%s: page never became idle", name)
		}
		if !page.idle.expectIdle() {
			t.Errorf("%s: an idle page is not expected to be idle", name)
		}
		if _, err := page.EvalReadOnly(`document.title`); err != nil {
			t.Fatal(err)
		}
		if !page.idle.expectIdle() {
			t.Errorf("%s: a read-only script restarted the quiet window", name)
		}
		if err := act(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if page.idle.expectIdle() {
			t.Errorf("%s: the action did not restart the quiet window", name)
		}
	}
}

func TestWaitInFlight(t *testing.T) {
	page, base := newIdleTestPage(t, func(string) string { return `<p>x</p>` })
	if err := page.Navigate(base + "/"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if page.WaitInFlight(ctx) {
		t.Error("reported a request on a quiet page")
	}
	inFlight := func(path string) {
		t.Helper()
		if _, err := page.Eval(`void fetch('` + path + `')`); err != nil {
			t.Fatal(err)
		}
		for start := time.Now(); !page.idle.requestsInFlight(); time.Sleep(5 * time.Millisecond) {
			if time.Since(start) > 5*time.Second {
				t.Fatal("request never seen")
			}
		}
	}
	inFlight("/slow")
	if !page.WaitInFlight(ctx) {
		t.Error("a request that ends was not waited for")
	}
	inFlight("/hang")
	start := time.Now()
	if page.WaitInFlight(ctx) {
		t.Error("a request that never ends was reported as ended")
	}
	if d := time.Since(start); d < settleCap-100*time.Millisecond || d > 2*settleCap {
		t.Errorf("gave up after %v, want %v", d, settleCap)
	}
}
