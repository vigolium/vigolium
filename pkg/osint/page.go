package osint

import (
	"context"
	"errors"
	"fmt"
	"io"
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
)

// errBotCheck is a page that never got past the site's bot check. It is an error
// rather than an empty answer: scraping whatever the check page contains is how
// "navigator.language" ends up in a list of related domains.
var errBotCheck = errors.New("blocked by the site's bot check")

const (
	pageMaxBody = 32 << 20
	pagePoll    = 500 * time.Millisecond
	// Several sites refuse Go's default User-Agent outright.
	pageUserAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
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

	mu      sync.Mutex // one page at a time: these are small free services
	browser *rod.Browser
	launch  *launcher.Launcher
	dataDir string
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
	return &PageFetcher{client: harvester.NewHTTPClient(timeout, proxy), proxy: proxy, timeout: timeout, browserPath: browserPath}
}

// Get returns the page at rawURL once ready accepts it. ready sees the raw body
// of the plain request, then the browser's HTML (or, for a JSON document, its
// text).
func (f *PageFetcher) Get(ctx context.Context, rawURL string, ready func(string) bool) (string, error) {
	body, status, err := f.plain(ctx, rawURL)
	if err == nil && status == http.StatusOK && ready(body) {
		return body, nil
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if f.browserPath == "" {
		if err != nil {
			return "", err
		}
		return "", fmt.Errorf("%w (HTTP %d, and no browser to retry with)", errBotCheck, status)
	}
	return f.viaBrowser(ctx, rawURL, ready)
}

func (f *PageFetcher) plain(ctx context.Context, rawURL string) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", pageUserAgent)
	resp, err := f.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, pageMaxBody))
	return string(raw), resp.StatusCode, err
}

func (f *PageFetcher) viaBrowser(ctx context.Context, rawURL string, ready func(string) bool) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.start(); err != nil {
		return "", err
	}
	page, err := f.browser.Context(ctx).Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		return "", fmt.Errorf("open browser page: %w", err)
	}
	defer func() { _ = page.Context(context.Background()).Close() }()

	page = page.Timeout(f.timeout)
	navErr := page.Navigate(rawURL)
	for {
		// Chrome shows a JSON document as text inside a <pre>.
		if res, err := page.Eval(`() => {
			const pre = document.querySelector('body > pre');
			return pre && document.body.children.length <= 2 ? pre.textContent : document.documentElement.outerHTML;
		}`); err == nil {
			if body := res.Value.Str(); ready(body) {
				return body, nil
			}
		}
		select {
		case <-page.GetContext().Done():
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if navErr != nil {
				return "", fmt.Errorf("open page in browser: %w", navErr)
			}
			return "", fmt.Errorf("%w (also in a browser, after %s)", errBotCheck, f.timeout)
		case <-time.After(pagePoll):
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
		Set("disable-dev-shm-usage").Set("no-first-run").Set("user-data-dir", dir)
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
