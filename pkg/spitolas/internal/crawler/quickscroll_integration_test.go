//go:build integration

package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/browser"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/config"
)

// scrollPages is one tall page per way of loading content late. quick says
// whether the whole sweep may skip the fixed pause; links is how many /found/
// links a full sweep reveals.
var scrollPages = []struct {
	name, head, body, script string
	quick                    bool
	links                    int
}{
	{name: "plain", quick: true},
	{name: "idle script", script: "document.body.addEventListener('click',()=>{})", quick: true},
	{name: "observer", script: "observe(s=>load(s,100))", links: 4},
	{name: "observer, delayed", script: "observe(s=>setTimeout(()=>seen(s)&&load(s,50),200))", links: 4},
	{name: "observer, slow response", script: "observe(s=>s===S[0]&&load(s,1500))", links: 1},
	{name: "scroll handler", script: "addEventListener('scroll',visible)", links: 4},
	{name: "debounced handler", script: "let t;addEventListener('scroll',()=>{clearTimeout(t);t=setTimeout(visible,350)})", links: 4},
	{name: "throttled handler", script: "let b;addEventListener('scroll',()=>{if(!b){b=1;setTimeout(()=>{b=0;visible()},300)}})", links: 4},
	{name: "polling", script: "setInterval(visible,250)", links: 4},
	{name: "smooth scrolling", head: "<style>html{scroll-behavior:smooth}</style>", script: "observe(s=>load(s,50))", links: 4},
	{name: "lazy images", body: `<img loading=lazy width=50 height=50 src="/slow?d=100" onload="link(this.parentNode)">`, links: 4},
	{name: "scroll box", body: "<div style='height:200px;overflow:auto'><p style='height:900px'>x</p></div>"},
	{name: "frame", body: "<iframe srcdoc='x'></iframe>"},
	{name: "animation", head: "<style>@keyframes f{to{opacity:.5}}section{animation:f 60s}</style>"},
	{name: "late timer", script: "setTimeout(()=>link(S[0]),2500)", links: 1},
	{name: "late response", script: "load(S[0],5000)", links: 1},
	{name: "infinite scroll", script: `let n=0,z=document.createElement('i');z.textContent='.';document.body.append(z);
		new IntersectionObserver(async es=>{if(!es[0].isIntersecting||n>=3)return;n++;await fetch('/slow?d=100');
		const s=document.createElement('section');s.style.height='1500px';link(s);z.before(s)}).observe(z)`, links: 3},
}

const scrollPageJS = `const S=[...document.querySelectorAll('section')];
function link(s){const a=document.createElement('a');a.href='/found/x';a.textContent='x';s.append(a)}
async function load(s,d){if(s.d)return;s.d=1;await fetch('/slow?d='+d);link(s)}
const seen=s=>{const r=s.getBoundingClientRect();return r.top<innerHeight&&r.bottom>0};
const visible=()=>S.filter(seen).forEach(s=>load(s,50));
function observe(f){const o=new IntersectionObserver(es=>es.forEach(e=>e.isIntersecting&&f(e.target)));S.forEach(s=>o.observe(s))}`

// newScrollPage serves scrollPages by index, and returns a crawler with a tab that has not navigated yet.
func newScrollPage(t *testing.T) (*Crawler, *browser.Page, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if d := r.FormValue("d"); r.URL.Path == "/slow" {
			wait, _ := time.ParseDuration(d + "ms")
			time.Sleep(wait)
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = fmt.Fprint(w, `<svg xmlns="http://www.w3.org/2000/svg" width="9" height="9"/>`)
			return
		}
		var i int
		if _, err := fmt.Sscanf(r.URL.Path, "/%d", &i); err != nil {
			http.NotFound(w, r)
			return
		}
		p := scrollPages[i]
		_, _ = fmt.Fprintf(w, "<!doctype html>%s<script>%s</script><body>%s<script>S.push(...document.querySelectorAll('section'));%s</script>",
			p.head, scrollPageJS, strings.Repeat("<section style='height:1500px'>"+p.body+"</section>", 4), p.script)
	}))
	t.Cleanup(srv.Close)

	cfg, err := config.New(srv.URL)
	if err != nil {
		t.Fatalf("config.New: %v", err)
	}
	cfg.Headless = true
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New crawler: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	pool, err := browser.NewPoolWithContext(ctx, cfg)
	if err != nil {
		t.Fatalf("browser pool: %v", err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	pool.SetCrawlContext(ctx)
	br := pool.Get()
	c.browser = br
	page, err := br.NewPage()
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}
	return c, page, srv.URL
}

// TestQuickScroll checks that a sweep skips the fixed pause only on pages that
// scrolling cannot change, and that every other page still gives up all of its
// links to the sweep.
func TestQuickScroll(t *testing.T) {
	c, page, base := newScrollPage(t)
	ctx := context.Background()
	for i, p := range scrollPages {
		t.Run(p.name, func(t *testing.T) {
			url := fmt.Sprintf("%s/%d", base, i)
			if err := page.NavigateCtx(ctx, url); err != nil {
				t.Fatal(err)
			}
			steps, y, done := c.quickScroll(ctx, page)
			if done != p.quick {
				t.Errorf("quickScroll done = %v after %d steps (offset %d), want %v", done, steps, y, p.quick)
			}
			if done && steps < 5 {
				t.Errorf("quick sweep of a 6000px page took %d steps", steps)
			}
			// The sweep itself leaves nothing that costs the page its next early exit.
			start := time.Now()
			if _, err := page.ElementXUnlessIdle("//nothing"); p.quick && (err == nil || time.Since(start) > 3*time.Second) {
				t.Errorf("page no longer idle after the quick sweep (%v)", time.Since(start))
			}
			// A fresh load, swept the way the crawl does it.
			if err := page.NavigateCtx(ctx, url); err != nil {
				t.Fatal(err)
			}
			c.scrollToLoadContent(ctx, page)
			n, err := page.Eval("document.querySelectorAll('a[href^=\"/found/\"]').length")
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(n) != fmt.Sprint(p.links) {
				t.Errorf("sweep revealed %v links, want %d", n, p.links)
			}
			if top, _ := page.Eval("window.scrollY"); p.quick && fmt.Sprint(top) != "0" {
				t.Errorf("window left at %v, want 0", top)
			}
		})
	}
}
