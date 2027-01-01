package osint

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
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
	// unwrap, when set, reads the result out of the engine's own address that
	// clicks go through. It returns "" for other links.
	unwrap func(*url.URL) string
	// browser says that a plain request never gets results.
	browser bool
}

// webURL is a search address whose pageParam is n*step+first after the first page.
func webURL(base, param, pageParam string, step, first int) func(string, int) string {
	return func(query string, n int) string {
		v := url.Values{param: {query}}
		if n > 0 {
			v.Set(pageParam, strconv.Itoa(n*step+first))
		}
		return base + "?" + v.Encode()
	}
}

var webEngines = []webEngine{
	{name: "google", url: webURL("https://www.google.com/search", "q", "start", searchPageSize, 0), own: []string{"google.com", "googleusercontent.com", "gstatic.com"}, browser: true, unwrap: googleTarget},
	{name: "bing", url: webURL("https://www.bing.com/search", "q", "first", searchPageSize, 1), own: []string{"bing.com", "bing.net"}, unwrap: bingTarget},
	{name: "duckduckgo", url: webURL("https://html.duckduckgo.com/html/", "q", "s", searchPageSize, 0), own: []string{"duckduckgo.com"}, unwrap: duckduckgoTarget},
	{name: "brave", url: webURL("https://search.brave.com/search", "q", "offset", 1, 0), own: []string{"brave.com"}, result: "a:has(.title)", browser: true},
	{name: "startpage", url: webURL("https://www.startpage.com/sp/search", "query", "page", 1, 1), own: []string{"startpage.com"}, result: "a.result-link, a.result-title", browser: true},
	{name: "mojeek", url: webURL("https://www.mojeek.com/search", "q", "s", searchPageSize, 1), own: []string{"mojeek.com"}},
	{name: "ecosia", url: webURL("https://www.ecosia.org/search", "q", "p", 1, 0), own: []string{"ecosia.org"}, result: "a[data-test-id='result-link']", browser: true},
	{name: "yahoo", url: webURL("https://search.yahoo.com/search", "p", "b", searchPageSize, 1), own: []string{"yahoo.com"}, browser: true, unwrap: yahooTarget},
	{name: "qwant", url: webURL("https://www.qwant.com/", "q", "p", 1, 1), own: []string{"qwant.com"}, result: "[data-testid='webResult'] a[href]", browser: true},
	{name: "yandex", url: webURL("https://yandex.com/search/", "text", "p", 1, 0), own: []string{"yandex.com", "yandex.ru", "yandex.net", "ya.ru"}, result: "a.OrganicTitle-Link", browser: true},
}

// WebEngines are the engines WebSearch asks by default.
var WebEngines = func() []string {
	names := make([]string, len(webEngines))
	for i, e := range webEngines {
		names[i] = e.name
	}
	return names
}()

// webRefusals is what the engines say, in lower case, instead of results when they
// take the caller for a program. Checks that a browser may pass by itself are not
// listed.
var webRefusals = []string{
	"unusual traffic from your computer network", "/sorry/index", "access temporarily suspended", "error-pages/blocked",
	"showcaptcha", "home-error/418", "anomaly-modal", "confirm that you are not a robot", "qwant is temporarily unavailable",
	"verifying you're not a bot", "verifying you're not a robot", "confirm you're not a bot", "confirm you're not a robot",
}

var plainApostrophes = strings.NewReplacer("’", "'", "&#39;", "'")

// webHidden is a result whose address the engine keeps from a caller it distrusts,
// as Brave does.
var webHidden = regexp.MustCompile(`href="/go/v1[/#][\w-]{40}`)

func webRefused(body string) bool {
	text := plainApostrophes.Replace(strings.ToLower(body))
	return slices.ContainsFunc(webRefusals, func(s string) bool { return strings.Contains(text, s) }) || webHidden.MatchString(body)
}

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
	hits := newCollector(onHit)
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
					return hits.add(e.name+"\x00"+query+"\x00"+h.URL, h)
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
	slices.SortStableFunc(hits.items, func(a, b WebHit) int {
		return strings.Compare(a.Query+"\x00"+a.URL+"\x00"+a.Source, b.Query+"\x00"+b.URL+"\x00"+b.Source)
	})
	return &Result[WebHit]{Items: hits.items, Sources: taskSources(tasks), Errors: errs}, nil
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
		var found []WebHit
		pageCtx, cancel := context.WithTimeout(ctx, pages.timeout)
		body, err := pages.Fetch(pageCtx, e.url(query, n), PageCheck{
			Ready: func(body string) bool {
				var text string
				found, text = e.results(body)
				return len(found) > 0 || (webNone.MatchString(text) && !webRefused(body))
			},
			Refused: webRefused, Browser: e.browser,
		})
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
		if webHidden.MatchString(body) {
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
		return underDomain(host, domain) &&
			(path == "" || strings.HasPrefix(strings.ToLower(u.Path), "/"+path))
	})
}

// results reads the links to other sites that are titles: the ones that contain a
// heading or are inside one, and those the engine marks in another way. When there
// are none it returns the text of the page instead, without its scripts, whose
// strings include every message the page could show.
func (e webEngine) results(body string) (hits []WebHit, text string) {
	base, err := url.Parse(e.url("", 0))
	if err != nil {
		return nil, ""
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return nil, ""
	}
	doc.Find("script, style, noscript, template, svg").Remove()
	selector := "h2 a[href], h3 a[href], a[href]:has(h2), a[href]:has(h3)"
	if e.result != "" {
		selector += ", " + e.result
	}
	seen := map[string]bool{}
	doc.Find(selector).Each(func(_ int, a *goquery.Selection) {
		href, _ := a.Attr("href")
		link := e.target(base, href)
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
		hits = append(hits, WebHit{URL: link, Title: name, Snippet: resultText(a, name)})
	})
	if len(hits) == 0 {
		text = doc.Text()
	}
	return hits, text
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

// target is the result behind a link of a page at base, or "" for other links.
func (e webEngine) target(base *url.URL, href string) string {
	u, err := base.Parse(strings.TrimSpace(href))
	if err != nil {
		return ""
	}
	if e.isOwn(u) {
		if e.unwrap == nil {
			return ""
		}
		if u, err = url.Parse(e.unwrap(u)); err != nil || e.isOwn(u) {
			return ""
		}
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	u.Fragment = ""
	return u.String()
}

func (e webEngine) isOwn(u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	return slices.ContainsFunc(e.own, func(domain string) bool { return underDomain(host, domain) })
}

func googleTarget(u *url.URL) string {
	if u.Path != "/url" {
		return ""
	}
	q := u.Query()
	return cmp.Or(q.Get("q"), q.Get("url"))
}

func bingTarget(u *url.URL) string {
	encoded, ok := strings.CutPrefix(u.Query().Get("u"), "a1")
	if !ok {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(encoded, "="))
	if err != nil {
		return ""
	}
	return string(raw)
}

func duckduckgoTarget(u *url.URL) string { return u.Query().Get("uddg") }

func yahooTarget(u *url.URL) string {
	_, rest, _ := strings.Cut(u.EscapedPath(), "/RU=")
	rest, _, _ = strings.Cut(rest, "/")
	link, _ := url.PathUnescape(rest)
	return link
}
