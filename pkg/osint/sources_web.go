package osint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// webSources are search engines whose results name hosts.
// Those billed per request, and those read from result pages made for people, run
// only when asked for.
var webSources = []nativeSource{
	{name: "baidu", slow: true, every: 2 * time.Second, fetch: baiduPages.fetch},
	{name: "brave", key: subscraping.RequiredKey, slow: true, every: time.Second, fetch: brave},
	{name: "duckduckgo", every: time.Second, fetch: duckduckgo},
	{name: "mojeek", key: subscraping.OptionalKey, slow: true, every: 2 * time.Second, fetch: mojeek},
	{name: "outcrawl", key: subscraping.RequiredKey, slow: true, every: time.Second, fetch: outcrawl},
	{name: "searchapi", key: subscraping.RequiredKey, slow: true, every: time.Second, fetch: searchapi},
	{name: "serply", key: subscraping.RequiredKey, slow: true, every: time.Second, fetch: serply},
	{name: "sourcegraph", every: 2 * time.Second, fetch: sourcegraphHosts},
	{name: "specstream", key: subscraping.RequiredKey, slow: true, every: 200 * time.Millisecond, fetch: specstream},
	{name: "yahoo", slow: true, every: 2 * time.Second, fetch: yahooPages.fetch},
}

const (
	// searchMaxPages bounds one query. The engines serve about 100 results.
	searchMaxPages = 10
	searchPageSize = 10
)

// inlineTag is markup that can sit inside a name in a result: sub.<b>example.com</b>.
var inlineTag = regexp.MustCompile(`(?i)</?(?:b|em|strong|wbr|mark)\b[^>]*>`)

// searchPages asks an engine for pages on the domain and pages that mention it,
// parallel queries at a time. page returns the text of the n-th result page, from
// 0, and whether another one follows.
func searchPages(q *sourceQuery, parallel int, page func(query string, n int) (text string, more bool, err error)) error {
	queries := []string{"site:" + q.domain, `"` + q.domain + `"`}
	return eachOf(q, parallel, queries, anyError, func(q *sourceQuery, query string) error {
		for n := range searchMaxPages {
			text, more, err := page(query, n)
			q.emitHostsIn(inlineTag.ReplaceAllString(text, ""))
			if err != nil || !more {
				return err
			}
		}
		return nil
	})
}

// searchHit is one result, in the field names of every engine here.
type searchHit struct {
	Title         string   `json:"title"`
	Snippet       string   `json:"snippet"`
	Description   string   `json:"description"`
	Desc          string   `json:"desc"`
	URL           string   `json:"url"`
	Link          string   `json:"link"`
	Domain        string   `json:"domain"`
	DisplayedLink string   `json:"displayed_link"`
	ExtraSnippets []string `json:"extra_snippets"`
}

func hitsText(hits []searchHit) string {
	var b strings.Builder
	for _, h := range hits {
		for _, s := range append(h.ExtraSnippets, h.Title, h.Snippet, h.Description, h.Desc, h.URL, h.Link, h.Domain, h.DisplayedLink) {
			b.WriteString(s)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// errAnswer is a 200 without the fields a search always has.
func errAnswer(detail string) error {
	if detail == "" {
		return errors.New("unexpected answer: it has no result list")
	}
	return errors.New("refused: " + detail)
}

func brave(ctx context.Context, q *sourceQuery) error {
	return searchPages(q, 2, func(query string, n int) (string, bool, error) {
		var d struct {
			Query *struct {
				More bool `json:"more_results_available"`
			} `json:"query"`
			// Web is left out when nothing matches.
			Web struct {
				Results []searchHit `json:"results"`
			} `json:"web"`
		}
		err := q.getJSON(ctx, "https://api.search.brave.com/res/v1/web/search?"+url.Values{
			"q": {query}, "count": {"20"}, "offset": {fmt.Sprint(n)}, "safesearch": {"off"}, "spellcheck": {"false"},
			"text_decorations": {"false"}, "extra_snippets": {"true"}, "result_filter": {"web"},
		}.Encode(), map[string]string{"Accept": "application/json", "X-Subscription-Token": q.key()}, &d)
		if err == nil && d.Query == nil {
			err = errAnswer("")
		}
		return hitsText(d.Web.Results), err == nil && d.Query.More && len(d.Web.Results) > 0, err
	})
}

// searchapi reads Google through searchapi.io.
func searchapi(ctx context.Context, q *sourceQuery) error {
	return searchPages(q, 2, func(query string, n int) (string, bool, error) {
		var d struct {
			Metadata json.RawMessage `json:"search_metadata"`
			Error    string          `json:"error"`
			// Organic is left out when nothing matches.
			Organic    []searchHit `json:"organic_results"`
			Pagination struct {
				Next string `json:"next"`
			} `json:"pagination"`
		}
		err := q.getJSON(ctx, "https://www.searchapi.io/api/v1/search?"+url.Values{
			"engine": {"google"}, "q": {query}, "page": {fmt.Sprint(n + 1)},
		}.Encode(), map[string]string{"Authorization": "Bearer " + q.key()}, &d)
		if err == nil && d.Metadata == nil {
			err = errAnswer(d.Error)
		}
		return hitsText(d.Organic), d.Pagination.Next != "" && len(d.Organic) > 0, err
	})
}

// serply reads Google through serply.io.
func serply(ctx context.Context, q *sourceQuery) error {
	return searchPages(q, 2, func(query string, n int) (string, bool, error) {
		var d struct {
			Results []searchHit `json:"results"`
			Detail  string      `json:"detail"`
		}
		u := "https://api.serply.io/v1/search/?" + url.Values{
			"q": {query}, "num": {fmt.Sprint(searchPageSize)}, "start": {fmt.Sprint(n * searchPageSize)},
		}.Encode()
		// Serply documents an empty list as the answer to a passing failure too,
		// so an empty first page is asked for twice.
		for try := 0; try == 0 || (try == 1 && n == 0 && len(d.Results) == 0); try++ {
			if err := q.getJSON(ctx, u, map[string]string{"X-Api-Key": q.key()}, &d); err != nil {
				return "", false, err
			}
			if d.Results == nil {
				return "", false, errAnswer(d.Detail)
			}
		}
		return hitsText(d.Results), len(d.Results) >= searchPageSize, nil
	})
}

func specstream(ctx context.Context, q *sourceQuery) error {
	return searchPages(q, 2, func(query string, n int) (string, bool, error) {
		var d struct {
			Data struct {
				Sources  []searchHit `json:"sources"`
				NextPage *int        `json:"next_page"`
			} `json:"data"`
		}
		// The fast tier returns the ranked results without writing an answer.
		err := q.getJSON(ctx, "https://api.specstream.ai/v1/web-search?"+url.Values{
			"q": {query}, "num": {fmt.Sprint(searchPageSize)}, "page": {fmt.Sprint(n + 1)}, "speed": {"fast"},
		}.Encode(), map[string]string{"Authorization": "Bearer " + q.key()}, &d)
		if err == nil && d.Data.Sources == nil {
			err = errAnswer("")
		}
		hits := d.Data.Sources
		return hitsText(hits), len(hits) > 0 && (d.Data.NextPage != nil || len(hits) >= searchPageSize), err
	})
}

// outcrawl has no pages, so it is asked for 20 results at once.
func outcrawl(ctx context.Context, q *sourceQuery) error {
	return searchPages(q, 2, func(query string, _ int) (string, bool, error) {
		payload, err := json.Marshal(map[string]any{"query": query, "limit": 20})
		if err != nil {
			return "", false, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.outcrawl.ai/v1/search", bytes.NewReader(payload))
		if err != nil {
			return "", false, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+q.key())
		body, err := q.send(req)
		if err != nil {
			return "", false, err
		}
		var d struct {
			Hits    []searchHit `json:"hits"`
			Message string      `json:"message"`
		}
		if err := json.Unmarshal(body, &d); err != nil {
			return "", false, err
		}
		if d.Hits == nil {
			return "", false, errAnswer(d.Message)
		}
		return hitsText(d.Hits), false, nil
	})
}

// duckduckgo asks the Instant Answer API, the engine's only interface for
// programs. It knows topics, not pages, so it rarely names a subdomain.
func duckduckgo(ctx context.Context, q *sourceQuery) error {
	body, err := q.get(ctx, "https://api.duckduckgo.com/?"+url.Values{"q": {q.domain}, "format": {"json"}, "no_html": {"1"}}.Encode(), nil)
	// Go's User-Agent gets the same complete answer under a 202.
	if err != nil && statusCode(err) != http.StatusAccepted {
		return err
	}
	var d struct {
		Abstract *string `json:"Abstract"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return err
	}
	if d.Abstract == nil {
		return errAnswer("")
	}
	q.emitHostsIn(string(body))
	return nil
}

// mojeek uses the API with a key and the website without one.
func mojeek(ctx context.Context, q *sourceQuery) error {
	if q.key() == "" {
		return mojeekPages.fetch(ctx, q)
	}
	return searchPages(q, 2, func(query string, n int) (string, bool, error) {
		var d struct {
			Response struct {
				Status  string      `json:"status"`
				Results []searchHit `json:"results"`
			} `json:"response"`
		}
		// The key has no documented header.
		err := q.getJSON(ctx, "https://api.mojeek.com/search?"+url.Values{
			"api_key": {q.key()}, "q": {query}, "fmt": {"json"}, "s": {fmt.Sprint(n*searchPageSize + 1)}, "t": {fmt.Sprint(searchPageSize)},
		}.Encode(), nil, &d)
		if err != nil {
			return "", false, err
		}
		// A spent quota is a 200 with "ERROR: <message>".
		if r := d.Response; r.Status != "OK" && (r.Results == nil || r.Status != "") {
			return "", false, errAnswer(r.Status)
		}
		return hitsText(d.Response.Results), len(d.Response.Results) >= searchPageSize, nil
	})
}

// resultPages reads an engine's HTML result pages.
type resultPages struct {
	// url is the address of a query's n-th page, from 0.
	url func(query string, n int) string
	// start opens the result list, when link alone also matches outside it.
	start string
	// link captures the address of one result.
	link *regexp.Regexp
	// none is what a page without results says.
	none *regexp.Regexp
}

var (
	baiduPages = resultPages{
		url: func(query string, n int) string {
			return "https://www.baidu.com/s?" + url.Values{"ie": {"utf-8"}, "wd": {query}, "pn": {fmt.Sprint(n * searchPageSize)}}.Encode()
		},
		link: regexp.MustCompile(`\bmu="(https?://[^"]+)"`),
		none: regexp.MustCompile(`没有找到|未找到相关结果`),
	}
	mojeekPages = resultPages{
		url: func(query string, n int) string {
			return "https://www.mojeek.com/search?" + url.Values{"q": {query}, "s": {fmt.Sprint(n*searchPageSize + 1)}}.Encode()
		},
		start: "results-standard",
		link:  regexp.MustCompile(`href="(https?://[^"]+)"`),
		none:  regexp.MustCompile(`(?i)no[ -]results|no pages found`),
	}
	yahooPages = resultPages{
		url: func(query string, n int) string {
			return "https://search.yahoo.com/search?" + url.Values{"p": {query}, "b": {fmt.Sprint(n*searchPageSize + 1)}, "pz": {fmt.Sprint(searchPageSize)}}.Encode()
		},
		link: regexp.MustCompile(`/RU=([^/"]+)/RK=`),
		none: regexp.MustCompile(`(?i)did not find results|no results`),
	}
)

// fetch reads pages until one has no new result. A page that has none and does
// not say so is a bot check, an error page or a new layout: a failure.
func (p resultPages) fetch(ctx context.Context, q *sourceQuery) error {
	// A redirect leads to a bot check or a consent form; it is not followed.
	client := *q.http
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	direct := *q
	direct.http = &client

	seen := map[string]bool{}
	// One page at a time, as a person reads them.
	return searchPages(q, 1, func(query string, n int) (string, bool, error) {
		body, err := direct.get(ctx, p.url(query, n), map[string]string{"User-Agent": httpmsg.BuiltinUserAgent})
		if code := statusCode(err); code >= 300 && code < 400 {
			return "", false, fmt.Errorf("the search was redirected (HTTP %d), usually to a bot check", code)
		}
		if err != nil {
			return "", false, err
		}
		text := string(body)
		list := text
		if p.start != "" {
			_, list, _ = strings.Cut(text, p.start)
		}
		links := p.link.FindAllStringSubmatch(list, -1)
		if len(links) == 0 {
			if p.none.MatchString(text) {
				return "", false, nil
			}
			return "", false, errors.New("no result list in the answer: a bot check, or the page has changed")
		}
		fresh := false
		for _, l := range links {
			if key := query + "\x00" + l[1]; !seen[key] {
				seen[key], fresh = true, true
			}
		}
		return list, fresh, nil
	})
}

// sourcegraphMatches is how many hundred code matches are read. The service
// lists a popular name's first 5000 in about 20 seconds.
const sourcegraphMatches = 50

// sourcegraphRead ends the reading of one search. Few names arrive later, though
// asking the service itself for less time than sourcegraphWait brings far fewer.
const sourcegraphRead = 25 * time.Second

// sourcegraphHosts reads the names public code mentions. The dot before the
// domain leaves out the files that name only the domain itself.
func sourcegraphHosts(ctx context.Context, q *sourceQuery) error {
	if err := q.pace.wait(ctx); err != nil {
		return err
	}
	read, cancel := context.WithTimeout(ctx, sourcegraphRead)
	defer cancel()
	err := NewCodeClient(q.http, nil).sourcegraph(read, "."+q.domain, sourcegraphMatches, func(m CodeMatch) {
		q.emitHostsIn(m.Snippet + "\n" + m.Path)
	})
	if err != nil && read.Err() != nil && ctx.Err() == nil {
		return fmt.Errorf("partial results: stopped after %s", sourcegraphRead)
	}
	return err
}
