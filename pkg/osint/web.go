package osint

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
)

// WebHit is one page a web search engine found.
type WebHit struct {
	URL     string `json:"url"`
	Title   string `json:"title"`
	Snippet string `json:"snippet"`
	Source  string `json:"source"`
	Query   string `json:"query"`
}

// webEngine is a web search engine, read from the result pages it makes for
// people. No key is needed; from some networks it answers with a bot check, which
// is reported and left alone.
type webEngine struct {
	name string
	// url is the address of a query's n-th result page, from 0.
	url func(query string, n int) string
	// own are the registrable domains of the engine, whose links are not results.
	own []string
	// result finds the results whose title is not a heading.
	result string
	// browser says that a plain request never gets results.
	browser bool
}

const webResultsPerPage = 10

func webURL(base, param string, more func(v url.Values, n int)) func(string, int) string {
	return func(query string, n int) string {
		v := url.Values{param: {query}}
		if n > 0 {
			more(v, n)
		}
		return base + "?" + v.Encode()
	}
}

func webOffset(param string, first int) func(url.Values, int) {
	return func(v url.Values, n int) { v.Set(param, strconv.Itoa(n*webResultsPerPage+first)) }
}

func webPage(param string, first int) func(url.Values, int) {
	return func(v url.Values, n int) { v.Set(param, strconv.Itoa(n+first)) }
}

var webEngines = []webEngine{
	{name: "google", url: webURL("https://www.google.com/search", "q", webOffset("start", 0)), own: []string{"google.com", "googleusercontent.com", "gstatic.com"}, browser: true},
	{name: "bing", url: webURL("https://www.bing.com/search", "q", webOffset("first", 1)), own: []string{"bing.com", "bing.net"}},
	{name: "duckduckgo", url: webURL("https://html.duckduckgo.com/html/", "q", webOffset("s", 0)), own: []string{"duckduckgo.com"}},
	{name: "brave", url: webURL("https://search.brave.com/search", "q", webPage("offset", 0)), own: []string{"brave.com"}, result: "a:has(.title)", browser: true},
	{name: "startpage", url: webURL("https://www.startpage.com/sp/search", "query", webPage("page", 1)), own: []string{"startpage.com"}, result: "a.result-link, a.result-title", browser: true},
	{name: "mojeek", url: webURL("https://www.mojeek.com/search", "q", webOffset("s", 1)), own: []string{"mojeek.com"}},
	{name: "ecosia", url: webURL("https://www.ecosia.org/search", "q", webPage("p", 0)), own: []string{"ecosia.org"}, result: "a[data-test-id='result-link']", browser: true},
	{name: "yahoo", url: webURL("https://search.yahoo.com/search", "p", webOffset("b", 1)), own: []string{"yahoo.com"}, browser: true},
	{name: "qwant", url: webURL("https://www.qwant.com/", "q", webPage("p", 1)), own: []string{"qwant.com"}, result: "[data-testid='webResult'] a[href]", browser: true},
	{name: "yandex", url: webURL("https://yandex.com/search/", "text", webPage("p", 0)), own: []string{"yandex.com", "yandex.ru", "yandex.net", "ya.ru"}, result: "a.OrganicTitle-Link", browser: true},
}

// WebEngines are the engines WebSearch asks by default.
var WebEngines = func() []string {
	names := make([]string, len(webEngines))
	for i, e := range webEngines {
		names[i] = e.name
	}
	return names
}()

// webRefused is what the engines say instead of results when they take the caller
// for a program. Checks that a browser may pass by itself are not listed.
var webRefused = regexp.MustCompile(`(?i)unusual traffic from your computer network|/sorry/index|access temporarily suspended|error-pages/blocked|` +
	`showcaptcha|home-error/418|anomaly-modal|(?:verifying|confirm) you(?:'|’|&#39;)re not a (?:ro)?bot|confirm that you are not a robot|` +
	`qwant is temporarily unavailable|href="/go/v1[/#][\w-]{40}`)

// webHidden is a result whose address the engine keeps from a caller it distrusts,
// as Brave does.
var webHidden = regexp.MustCompile(`href="/go/v1[/#][\w-]{40}`)

// webNone is what they say when nothing matches.
var webNone = regexp.MustCompile(`(?i)did not match any documents|there are no results for|no results found|no results for|not many great matches|` +
	`no pages found|we did not find results|nothing found|no more results`)

// errSiteIgnored is an answer to a query without its "site:" term.
var errSiteIgnored = errors.New("ignored the site: filter")

// siteFilter is a "site:" term of a query.
var siteFilter = regexp.MustCompile(`(?:^|[\s(])site:([^\s)]+)`)

// WebSearch asks each engine for each query, reading up to maxPages result pages.
// The engines are asked side by side, the pages of one in turn. onHit, when set,
// gets each result as it arrives.
func WebSearch(ctx context.Context, pages *PageFetcher, queries, engines []string, maxPages int, onHit func(WebHit)) (*Result[WebHit], error) {
	selected, err := pick(WebEngines, engines)
	if err != nil {
		return nil, err
	}
	var (
		mu   sync.Mutex
		seen = map[string]bool{}
		out  = []WebHit{}
	)
	var tasks []task
	for _, e := range webEngines {
		if !slices.Contains(selected, e.name) {
			continue
		}
		tasks = append(tasks, task{source: e.name, run: func(ctx context.Context) error {
			pace := &pacer{every: 2 * time.Second}
			var errs []error
			for _, query := range queries {
				err := e.search(ctx, pages, pace, query, maxPages, func(h WebHit) bool {
					h.Source, h.Query = e.name, query
					mu.Lock()
					defer mu.Unlock()
					key := e.name + "\x00" + query + "\x00" + h.URL
					if seen[key] {
						return false
					}
					seen[key] = true
					out = append(out, h)
					if onHit != nil {
						onHit(h)
					}
					return true
				})
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", query, err))
				}
				// Another query gets around a dropped operator at most.
				if err != nil && !errors.Is(err, errSiteIgnored) {
					break
				}
			}
			return errors.Join(errs...)
		}})
	}
	errs := runTasks(ctx, max(1, len(tasks)), tasks, newRedactor(nil))
	slices.SortStableFunc(out, func(a, b WebHit) int {
		return strings.Compare(a.Query+"\x00"+a.URL+"\x00"+a.Source, b.Query+"\x00"+b.URL+"\x00"+b.Source)
	})
	return &Result[WebHit]{Items: out, Sources: taskSources(tasks), Errors: errs}, nil
}

// search reads result pages until one has nothing new. emit reports whether a
// result was new.
func (e webEngine) search(ctx context.Context, pages *PageFetcher, pace *pacer, query string, maxPages int, emit func(WebHit) bool) error {
	var sites []string
	for _, m := range siteFilter.FindAllStringSubmatch(query, -1) {
		sites = append(sites, strings.ToLower(strings.Trim(m[1], `"`)))
	}
	for n := range maxPages {
		if err := pace.wait(ctx); err != nil {
			return err
		}
		open := pages.GetUnless
		if e.browser {
			open = pages.Browse
		}
		pageCtx, cancel := context.WithTimeout(ctx, pages.timeout)
		body, err := open(pageCtx, e.url(query, n),
			func(body string) bool {
				return len(e.results(body)) > 0 || (!webRefused.MatchString(body) && webNone.MatchString(visibleText(body)))
			},
			webRefused.MatchString)
		cancel()
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			err = fmt.Errorf("no answer within %s", pages.timeout)
		}
		if err != nil {
			if n > 0 && errors.Is(err, errBotCheck) {
				return fmt.Errorf("stopped at result page %d: %w", n+1, err)
			}
			return err
		}
		found := e.results(body)
		kept, fresh := 0, false
		for _, h := range found {
			// An engine that distrusts the caller drops the operators of the query.
			if len(sites) > 0 && !onSite(h.URL, sites) {
				continue
			}
			kept++
			fresh = emit(h) || fresh
		}
		if n == 0 && kept == 0 && len(found) > 0 {
			return fmt.Errorf("%w: none of its %d results are on %s", errSiteIgnored, len(found), strings.Join(sites, ", "))
		}
		if hidden := len(webHidden.FindAllString(body, -1)); hidden > 0 {
			return fmt.Errorf("%w: it kept the addresses of its other results to itself", errBotCheck)
		}
		if !fresh {
			return nil
		}
	}
	return nil
}

// onSite reports whether rawURL is on one of sites, each a domain with an
// optional path, as "site:" takes them.
func onSite(rawURL string, sites []string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return slices.ContainsFunc(sites, func(site string) bool {
		domain, path, _ := strings.Cut(site, "/")
		domain = strings.TrimPrefix(domain, "*.")
		return (host == domain || strings.HasSuffix(host, "."+domain)) &&
			(path == "" || strings.HasPrefix(strings.ToLower(u.Path), "/"+path))
	})
}

// visibleText is the text of a page without its scripts, whose strings include
// every message the page could show.
func visibleText(body string) string {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return ""
	}
	doc.Find("script, style, noscript, template").Remove()
	return doc.Text()
}

// results reads the links to other sites that are titles: the ones that contain a
// heading or are inside one, and those the engine marks in another way.
func (e webEngine) results(body string) []WebHit {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return nil
	}
	doc.Find("script, style, noscript, template, svg").Remove()
	selector := "h2 a[href], h3 a[href], a[href]:has(h2), a[href]:has(h3)"
	if e.result != "" {
		selector += ", " + e.result
	}
	var out []WebHit
	seen := map[string]bool{}
	doc.Find(selector).Each(func(_ int, a *goquery.Selection) {
		href, _ := a.Attr("href")
		link := e.target(href)
		if link == "" || seen[link] {
			return
		}
		title := a.Find("h2, h3, .title").First()
		if title.Length() == 0 {
			title = a
		}
		name := oneLine(title.Text())
		if name == "" {
			return
		}
		seen[link] = true
		out = append(out, WebHit{URL: link, Title: name, Snippet: resultText(a, name)})
	})
	return out
}

// resultText is the text around a title: the smallest enclosing element that says
// clearly more than the title does.
func resultText(a *goquery.Selection, title string) string {
	for p := a.Parent(); p.Length() > 0 && goquery.NodeName(p) != "body"; p = p.Parent() {
		if p.Find("h2, h3").Length() > 1 {
			return ""
		}
		if text := oneLine(p.Text()); len(text) > len(title)+60 {
			return strings.TrimSpace(strings.Replace(text, title, "", 1))
		}
	}
	return ""
}

// target is the result behind a link: engines send clicks through an address of
// their own that has the real one as a parameter. It is "" for other links.
func (e webEngine) target(href string) string {
	base, err := url.Parse(e.url("", 0))
	if err != nil {
		return ""
	}
	u, err := base.Parse(strings.TrimSpace(href))
	if err != nil {
		return ""
	}
	if e.isOwn(u) {
		q := u.Query()
		next := ""
		switch {
		case q.Get("uddg") != "": // DuckDuckGo
			next = q.Get("uddg")
		case u.Path == "/url": // Google
			next = q.Get("q")
			if next == "" {
				next = q.Get("url")
			}
		case strings.HasPrefix(q.Get("u"), "a1"): // Bing
			raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(q.Get("u")[2:], "="))
			if err != nil {
				return ""
			}
			next = string(raw)
		default: // Yahoo
			if _, rest, ok := strings.Cut(u.EscapedPath(), "/RU="); ok {
				rest, _, _ = strings.Cut(rest, "/")
				next, _ = url.PathUnescape(rest)
			}
		}
		if u, err = url.Parse(next); err != nil || e.isOwn(u) {
			return ""
		}
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	u.Fragment = ""
	return u.String()
}

func (e webEngine) isOwn(u *url.URL) bool { return onSite("https://"+u.Host, e.own) }
