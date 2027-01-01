package osint

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"

	"github.com/vigolium/vigolium/internal/scratch"
	"github.com/vigolium/vigolium/pkg/cftbrowser"
	"github.com/vigolium/vigolium/pkg/harvester"
	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// errBotCheck is a page that never got past the site's bot check. It is an error
// rather than an empty answer: scraping whatever the check page contains is how
// "navigator.language" ends up in a list of related domains.
var errBotCheck = errors.New("blocked by the site's bot check")

const (
	pageMaxBody = 32 << 20
	pagePoll    = 250 * time.Millisecond
	// pageSettle is how long a page that has loaded may take to show what was
	// asked for. A bot check that lets a browser through does so in a few
	// seconds.
	pageSettle = 10 * time.Second
	// pageGrow is how long a page with the expected content may keep growing.
	pageGrow = 2 * time.Second
)

// PageFetcher reads pages of sites that have no API. It asks with a plain HTTP
// request first and, when that does not return the expected content, opens the
// page in the installed Chrome, headless, as a visitor would. It does not solve
// or evade challenges: a page that stays blocked is errBotCheck.
type PageFetcher struct {
	client  *http.Client
	proxy   string
	timeout time.Duration
	// browserPath is the Chrome to use; "" disables the fallback.
	browserPath string

	mu      sync.Mutex
	hosts   map[string]*pageHost
	browser *rod.Browser
	launch  *launcher.Launcher
	dataDir string
}

// pageHost lets one page of a host load at a time: these are small free services.
// Different hosts load side by side.
type pageHost struct {
	turn sync.Mutex
	// blocked says the bot check refused the browser: the next page would only
	// wait for the same refusal. It is read and set in turn.
	blocked bool
}

// PageCheck is how to tell what a page is. Its functions see the raw body of the
// plain request, then the browser's HTML (or, for a JSON document, its text).
type PageCheck struct {
	// Ready accepts the page that was asked for.
	Ready func(string) bool
	// Refused, when set, accepts a page that says no, which is then not waited on
	// as one that is still loading.
	Refused func(string) bool
	// Browser says that a plain request is of no use. It is then only made when
	// there is no browser.
	Browser bool
}

// NewPageFetcher returns a fetcher; useBrowser allows the Chrome fallback, with
// browserPath or, when that is empty, an already installed Chrome. Nothing is
// downloaded. Close it when done.
func NewPageFetcher(timeout time.Duration, proxy string, useBrowser bool, browserPath string) *PageFetcher {
	if timeout <= 0 {
		timeout = 40 * time.Second
	}
	switch {
	case !useBrowser:
		browserPath = ""
	case browserPath == "":
		if p, err := cftbrowser.FindCachedBrowser(); err == nil {
			browserPath = p
		} else if p, _, err := cftbrowser.SystemChromium(); err == nil {
			browserPath = p
		} else if p, ok := launcher.LookPath(); ok {
			browserPath = p
		}
	}
	return &PageFetcher{client: harvester.NewHTTPClient(timeout, proxy), proxy: proxy, timeout: timeout, browserPath: browserPath, hosts: map[string]*pageHost{}}
}

// Get returns the page at rawURL once ready accepts it.
func (f *PageFetcher) Get(ctx context.Context, rawURL string, ready func(string) bool) (string, error) {
	return f.Fetch(ctx, rawURL, PageCheck{Ready: ready})
}

// Fetch returns the page at rawURL once check.Ready accepts it.
func (f *PageFetcher) Fetch(ctx context.Context, rawURL string, check PageCheck) (string, error) {
	if check.Browser && f.browserPath != "" {
		return f.viaBrowser(ctx, rawURL, check, true)
	}
	// Several sites refuse Go's default User-Agent outright.
	body, err := get(ctx, f.client, rawURL, map[string]string{"User-Agent": httpmsg.BuiltinUserAgent}, pageMaxBody)
	if err == nil && check.Ready(string(body)) {
		return string(body), nil
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if f.browserPath == "" {
		status := statusCode(err)
		if status == 0 {
			return "", err
		}
		return "", fmt.Errorf("%w (HTTP %d, and no browser to retry with)", errBotCheck, status)
	}
	return f.viaBrowser(ctx, rawURL, check, err != nil)
}

// viaBrowser opens rawURL in Chrome. blockOnTimeout says that a page which never
// gets ready means the host refuses the caller, not that this page is different.
func (f *PageFetcher) viaBrowser(ctx context.Context, rawURL string, check PageCheck, blockOnTimeout bool) (string, error) {
	name := httpmsg.HostnameFromURL(rawURL)
	f.mu.Lock()
	host := f.hosts[name]
	if host == nil {
		host = &pageHost{}
		f.hosts[name] = host
	}
	f.mu.Unlock()
	host.turn.Lock()
	defer host.turn.Unlock()
	if host.blocked {
		return "", fmt.Errorf("%w (as on an earlier page)", errBotCheck)
	}

	f.mu.Lock()
	err := f.start()
	browser := f.browser
	f.mu.Unlock()
	if err != nil {
		return "", err
	}
	page, err := browser.Context(ctx).Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		return "", fmt.Errorf("open browser page: %w", err)
	}
	defer func() { _ = page.Context(context.Background()).Close() }()

	page = page.Timeout(f.timeout)
	navErr := page.Navigate(rawURL)
	// Navigate returns once the server has answered.
	opened := time.Now()
	var (
		last     string
		ready    bool      // whether last is
		accepted time.Time // when a page first was
	)
	for {
		// Chrome shows a JSON document as text inside a <pre>.
		if res, err := page.Eval(`() => {
			const pre = document.querySelector('body > pre');
			return pre && document.body.children.length <= 2 ? pre.textContent : document.documentElement.outerHTML;
		}`); err == nil {
			body := res.Value.Str()
			grown := len(body) != len(last)
			if body != last {
				last, ready = body, check.Ready(body)
				if !ready && check.Refused != nil && check.Refused(body) {
					host.blocked = true
					return "", fmt.Errorf("%w (also in a browser)", errBotCheck)
				}
			}
			if ready {
				if accepted.IsZero() {
					accepted, grown = time.Now(), true
				}
				// The rest of a list may still be on its way.
				if !grown || time.Since(accepted) > pageGrow || !sleep(page.GetContext(), pagePoll/2) {
					return body, nil
				}
				continue
			}
		}
		if navErr != nil && ctx.Err() == nil {
			return "", fmt.Errorf("open page in browser: %w", navErr)
		}
		if waited := time.Since(opened); waited > pageSettle {
			host.blocked = host.blocked || blockOnTimeout
			return "", fmt.Errorf("%w (also in a browser, after %s)", errBotCheck, waited.Round(time.Second))
		}
		if !sleep(page.GetContext(), pagePoll) {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", fmt.Errorf("%w (also in a browser, after %s)", errBotCheck, f.timeout)
		}
	}
}

// start launches Chrome on first use. The caller holds f.mu.
func (f *PageFetcher) start() error {
	if f.browser != nil {
		return nil
	}
	dir, err := scratch.MkdirTemp("osint-browser-*")
	if err != nil {
		return err
	}
	l := launcher.New().Bin(f.browserPath).Headless(true).
		// Chrome refuses to run sandboxed as root.
		NoSandbox(os.Geteuid() == 0).
		Set("disable-dev-shm-usage").Set("no-first-run").Set("user-data-dir", dir).
		// Only the text is read.
		Set("blink-settings", "imagesEnabled=false")
	if f.proxy != "" {
		l = l.Proxy(f.proxy)
	}
	u, err := l.Launch()
	if err != nil {
		_ = os.RemoveAll(dir)
		return fmt.Errorf("start browser: %w", err)
	}
	b := rod.New().ControlURL(u)
	if err := b.Connect(); err != nil {
		l.Kill()
		_ = os.RemoveAll(dir)
		return fmt.Errorf("connect to browser: %w", err)
	}
	f.browser, f.launch, f.dataDir = b, l, dir
	return nil
}

// Close stops the browser, if one was started.
func (f *PageFetcher) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.browser == nil {
		return
	}
	_ = f.browser.Close()
	f.launch.Kill()
	_ = os.RemoveAll(f.dataDir)
	f.browser = nil
}
