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

	mu sync.Mutex
	// turns let one page of a host load at a time: these are small free services.
	// Different hosts load side by side.
	turns   map[string]*sync.Mutex
	browser *rod.Browser
	launch  *launcher.Launcher
	dataDir string
	// blocked are the hosts whose bot check refused the browser: the next page
	// would only wait for the same refusal.
	blocked map[string]bool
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
	return &PageFetcher{client: harvester.NewHTTPClient(timeout, proxy), proxy: proxy, timeout: timeout, browserPath: browserPath, turns: map[string]*sync.Mutex{}, blocked: map[string]bool{}}
}

// Get returns the page at rawURL once ready accepts it. ready sees the raw body
// of the plain request, then the browser's HTML (or, for a JSON document, its
// text).
func (f *PageFetcher) Get(ctx context.Context, rawURL string, ready func(string) bool) (string, error) {
	return f.GetUnless(ctx, rawURL, ready, nil)
}

// GetUnless is Get for a site whose refusal can be told from a page that is still
// loading: once refused accepts the browser's page, it is not waited for.
func (f *PageFetcher) GetUnless(ctx context.Context, rawURL string, ready, refused func(string) bool) (string, error) {
	// Several sites refuse Go's default User-Agent outright.
	body, err := get(ctx, f.client, rawURL, map[string]string{"User-Agent": httpmsg.BuiltinUserAgent}, pageMaxBody)
	if err == nil && ready(string(body)) {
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
	return f.viaBrowser(ctx, rawURL, ready, refused, err != nil)
}

// Browse is GetUnless for a page that is known to be of no use to a plain request.
// That request is only made when there is no browser.
func (f *PageFetcher) Browse(ctx context.Context, rawURL string, ready, refused func(string) bool) (string, error) {
	if f.browserPath == "" {
		return f.GetUnless(ctx, rawURL, ready, refused)
	}
	return f.viaBrowser(ctx, rawURL, ready, refused, true)
}

// viaBrowser opens rawURL in Chrome. turnedAway says the plain request was, rather
// than answered with a page ready does not accept.
func (f *PageFetcher) viaBrowser(ctx context.Context, rawURL string, ready, refused func(string) bool, turnedAway bool) (string, error) {
	host := httpmsg.HostnameFromURL(rawURL)
	f.mu.Lock()
	turn := f.turns[host]
	if turn == nil {
		turn = &sync.Mutex{}
		f.turns[host] = turn
	}
	f.mu.Unlock()
	turn.Lock()
	defer turn.Unlock()

	f.mu.Lock()
	blocked, err := f.blocked[host], error(nil)
	if !blocked {
		err = f.start()
	}
	browser := f.browser
	f.mu.Unlock()
	if blocked {
		return "", fmt.Errorf("%w (as on an earlier page)", errBotCheck)
	}
	if err != nil {
		return "", err
	}
	block := func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.blocked[host] = true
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
	var last string // the page when ready first accepted it
	var accepted time.Time
	for {
		// Chrome shows a JSON document as text inside a <pre>.
		if res, err := page.Eval(`() => {
			const pre = document.querySelector('body > pre');
			return pre && document.body.children.length <= 2 ? pre.textContent : document.documentElement.outerHTML;
		}`); err == nil {
			body := res.Value.Str()
			if ready(body) {
				// The rest of a list may still be on its way.
				if len(body) == len(last) || (last != "" && time.Since(accepted) > pageGrow) {
					return body, nil
				}
				if last == "" {
					accepted = time.Now()
				}
				last = body
				if sleep(page.GetContext(), pagePoll/2) {
					continue
				}
				return body, nil
			}
			if refused != nil && refused(body) {
				block()
				return "", fmt.Errorf("%w (also in a browser)", errBotCheck)
			}
		}
		if navErr != nil && ctx.Err() == nil {
			return "", fmt.Errorf("open page in browser: %w", navErr)
		}
		if waited := time.Since(opened); waited > pageSettle {
			if turnedAway {
				block()
			}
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
