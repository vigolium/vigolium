package osint

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"golang.org/x/net/publicsuffix"
)

// passiveSources are passive DNS, certificate, archive and code sources.
var passiveSources = []nativeSource{
	{name: "gitlab", key: subscraping.OptionalKey, every: 1500 * time.Millisecond, fetch: fetchGitLab},
	// The lowest documented rate is 10 requests a second: https://hexawatch.eu/docs
	{name: "hexawatch", key: subscraping.OptionalKey, every: 200 * time.Millisecond, fetch: fetchHexawatch},
	{name: "subanalyzer", key: subscraping.RequiredKey, every: 200 * time.Millisecond, fetch: fetchSubAnalyzer},
	{name: "validin", key: subscraping.RequiredKey, every: time.Second, fetch: fetchValidin},
	{name: "vantaprism", key: subscraping.OptionalKey, every: 200 * time.Millisecond, fetch: fetchVantaPrism},
	{name: "whoisfreaks", key: subscraping.RequiredKey, slow: true, every: time.Second, fetch: fetchWhoisFreaks},
	{name: "builtwith", key: subscraping.RequiredKey, every: time.Second, fetch: fetchBuiltWith},
	{name: "chaos", key: subscraping.RequiredKey, every: time.Second, fetch: fetchChaos},
	{name: "commoncrawl", key: subscraping.NoKey, slow: true, every: time.Second, fetch: fetchCommonCrawl},
	{name: "github", key: subscraping.RequiredKey, slow: true, every: time.Second, fetch: fetchGitHub},
	{name: "hackertarget", key: subscraping.OptionalKey, every: 500 * time.Millisecond, fetch: fetchHackerTarget},
	{name: "reconeer", key: subscraping.RequiredKey, every: time.Second, fetch: fetchReconeer},
	{name: "robtex", key: subscraping.OptionalKey, every: 500 * time.Millisecond, fetch: fetchRobtex},
	{name: "securitytrails", key: subscraping.RequiredKey, every: 500 * time.Millisecond, fetch: fetchSecurityTrails},
	{name: "sitedossier", key: subscraping.NoKey, slow: true, every: 7500 * time.Millisecond, fetch: fetchSiteDossier},
	{name: "urlscan", key: subscraping.OptionalKey, every: 2 * time.Second, fetch: fetchURLScan},
	{name: "waybackarchive", key: subscraping.NoKey, slow: true, every: 4 * time.Second, fetch: fetchWaybackArchive},
	{name: "windvane", key: subscraping.RequiredKey, every: time.Second, fetch: fetchWindvane},
}

// errMorePages is the error of a source that stopped at its page bound.
func errMorePages(pages int) error {
	return fmt.Errorf("stopped after %d pages; more results exist", pages)
}

var errUnexpectedAnswer = errors.New("unexpected answer")

// withKeys asks with the first key, and with the next one while the service
// rejects it (401, 403) or its quota is used up (429). The key that worked is
// first from then on. Without keys it asks once with "".
func (q *sourceQuery) withKeys(ask func(key string) error) error {
	if len(q.keys) == 0 {
		return ask("")
	}
	var err error
	for range q.keys {
		err = ask(q.key())
		switch statusCode(err) {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
			q.keys = append(slices.Clone(q.keys[1:]), q.keys[0])
		default:
			return err
		}
	}
	return err
}

// getJSONKeyed is getJSON with the key in the named header, after prefix.
func (q *sourceQuery) getJSONKeyed(ctx context.Context, rawURL, header, prefix string, out any) error {
	return q.withKeys(func(key string) error {
		headers := map[string]string{"Accept": "application/json"}
		if key != "" {
			headers[header] = prefix + key
		}
		return q.getJSON(ctx, rawURL, headers, out)
	})
}

// postJSON sends in as JSON and decodes the answer.
func (q *sourceQuery) postJSON(ctx context.Context, rawURL string, headers map[string]string, in, out any) error {
	body, err := postTo(ctx, q, rawURL, headers, in)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

// eachOf runs f on every item of in, at most n at a time, and joins the errors
// in the order of in. After an error for which stop holds, or errDone, it starts
// no more. Every call has its own copy of q, since withKeys changes it, and they
// emit one at a time.
func eachOf[T any](q *sourceQuery, n int, in []T, stop func(error) bool, f func(q *sourceQuery, item T) error) error {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		stopped atomic.Bool
		errs    = make([]error, len(in))
		slots   = make(chan struct{}, n)
	)
	emit := func(h string) {
		mu.Lock()
		defer mu.Unlock()
		q.emit(h)
	}
	for i, item := range in {
		slots <- struct{}{}
		if stopped.Load() {
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			own := *q
			own.emit = emit
			err := f(&own, item)
			if err != nil && (errors.Is(err, errDone) || stop(err)) {
				stopped.Store(true)
			}
			if !errors.Is(err, errDone) {
				errs[i] = err
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

// errDone tells eachOf that the remaining items have nothing to add.
var errDone = errors.New("done")

func anyError(error) bool { return true }

// rateLimited holds for the failure that the next request would meet as well.
func rateLimited(err error) bool { return statusCode(err) == http.StatusTooManyRequests }

// getWithHeader is get for the services that put paging or rate limits in the
// answer's headers.
func getWithHeader(ctx context.Context, client *http.Client, rawURL string, headers map[string]string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err == nil && resp.StatusCode != http.StatusOK {
		err = statusError{host: req.URL.Host, code: resp.StatusCode}
	}
	return body, resp.Header, err
}

// decodeEscapes undoes up to three layers of URL escapes, leaving malformed
// ones: url.QueryUnescape gives up on the whole text at the first of those.
func decodeEscapes(text string) string {
	if strings.IndexByte(text, '%') < 0 {
		return text
	}
	b := []byte(text)
	for range 3 {
		n := decodeLayer(b)
		if n == len(b) {
			break
		}
		b = b[:n]
	}
	return string(b)
}

// decodeLayer undoes one layer of URL escapes in place and returns the new length.
func decodeLayer(b []byte) int {
	n := 0
	for i := 0; i < len(b); {
		next := bytes.IndexByte(b[i:], '%')
		if next < 0 {
			next = len(b) - i
		}
		if n != i {
			copy(b[n:], b[i:i+next])
		}
		n, i = n+next, i+next
		if i == len(b) {
			break
		}
		if i+2 < len(b) && unhex(b[i+1]) >= 0 && unhex(b[i+2]) >= 0 {
			b[n] = byte(unhex(b[i+1])<<4 | unhex(b[i+2]))
			i += 3
		} else {
			b[n] = '%'
			i++
		}
		n++
	}
	return n
}

// unhex is the value of a hexadecimal digit, or -1.
func unhex(c byte) int {
	switch {
	case '0' <= c && c <= '9':
		return int(c - '0')
	case 'a' <= c|0x20 && c|0x20 <= 'f':
		return int(c|0x20-'a') + 10
	}
	return -1
}

// fetchHexawatch reads Hexawatch's certificate index. Without a key it serves
// only the first 1,000 names.
func fetchHexawatch(ctx context.Context, q *sourceQuery) error {
	const maxPages = 50
	cursor, sent := "", map[string]bool{"": true}
	for range maxPages {
		v := url.Values{"q": {"*." + q.domain}, "client": {"vigolium"}}
		if cursor != "" {
			v.Set("cursor", cursor)
		}
		var d struct {
			Hits []struct {
				SAN string `json:"san"`
			} `json:"hits"`
			Next string `json:"next_cursor"`
			Hint struct {
				Reason string `json:"reason"`
			} `json:"upgrade_hint"`
		}
		if err := q.getJSONKeyed(ctx, "https://api.hexawatch.eu/api/search?"+v.Encode(), "Authorization", "Bearer ", &d); err != nil {
			return err
		}
		if d.Hits == nil {
			return errUnexpectedAnswer
		}
		for _, h := range d.Hits {
			q.emit(h.SAN)
		}
		if d.Hint.Reason == "truncated" {
			return fmt.Errorf("the plan limits the answer to %d names; more exist", len(d.Hits))
		}
		if len(d.Hits) == 0 || sent[d.Next] {
			return nil
		}
		cursor = d.Next
		sent[cursor] = true
	}
	return errMorePages(maxPages)
}

// fetchSubAnalyzer reads the newest scan SubAnalyzer already holds; it never
// starts one.
func fetchSubAnalyzer(ctx context.Context, q *sourceQuery) error {
	const (
		origin   = "https://subanalyzer.com"
		maxPages = 200
	)
	var scan struct{ ID, Status string }
	err := q.getJSONKeyed(ctx, origin+"/api/v1/domains/"+url.PathEscape(q.domain), "Authorization", "Bearer ", &scan)
	if statusCode(err) == http.StatusNotFound {
		return nil // never scanned
	}
	if err != nil {
		return err
	}
	if scan.ID == "" {
		return errUnexpectedAnswer
	}
	page, seen := origin+"/api/v1/scans/"+url.PathEscape(scan.ID)+"/subdomains?limit=200", map[string]bool{}
	for range maxPages {
		seen[page] = true
		var d struct {
			Next    string `json:"next"`
			Results []struct {
				Subdomain string `json:"subdomain"`
			} `json:"results"`
		}
		if err := q.getJSONKeyed(ctx, page, "Authorization", "Bearer ", &d); err != nil {
			return err
		}
		for _, r := range d.Results {
			q.emit(r.Subdomain)
		}
		if d.Next == "" || len(d.Results) == 0 {
			if scan.Status != "" && scan.Status != "completed" {
				return fmt.Errorf("the newest scan is %s; its list may be incomplete", scan.Status)
			}
			return nil
		}
		// The key must not follow a link to another host.
		base, _ := url.Parse(origin)
		next, err := base.Parse(d.Next)
		if err != nil || next.Scheme != base.Scheme || next.Host != base.Host {
			return errors.New("the next page link points at another host")
		}
		if page = next.String(); seen[page] {
			return nil
		}
	}
	return errMorePages(maxPages)
}

// fetchValidin asks Validin, which has no pages: the plan caps the one answer.
func fetchValidin(ctx context.Context, q *sourceQuery) error {
	var d struct {
		Records *struct {
			Subdomains []struct {
				Value string `json:"value"`
			} `json:"subdomains"`
		} `json:"records"`
		Limited  bool `json:"limited"`
		Returned int  `json:"records_returned"`
	}
	u := "https://app.validin.com/api/axon/domain/subdomains/" + url.PathEscape(q.domain) + "?wildcard=true&limit=20000"
	if err := q.getJSONKeyed(ctx, u, "Authorization", "Bearer ", &d); err != nil {
		return err
	}
	if d.Records == nil {
		return errUnexpectedAnswer
	}
	for _, r := range d.Records.Subdomains {
		q.emit(r.Value)
	}
	if d.Limited {
		return fmt.Errorf("the plan limits the answer to %d names; more exist", d.Returned)
	}
	return nil
}

// fetchVantaPrism lists the hosts seen in infostealer logs. The second request
// adds the hosts of the most used login URLs.
func fetchVantaPrism(ctx context.Context, q *sourceQuery) error {
	return eachOf(q, 2, []string{"domain", "domain/urls"}, anyError, func(q *sourceQuery, path string) error {
		var d struct {
			Data json.RawMessage `json:"data"`
		}
		u := "https://api.vantaprism.io/v1/osint/" + path + "?value=" + url.QueryEscape(q.domain)
		if err := q.getJSONKeyed(ctx, u, "api-key", "", &d); err != nil {
			return err
		}
		if len(d.Data) == 0 {
			return errUnexpectedAnswer
		}
		q.emitHostsIn(string(d.Data)) // null for an unknown domain
		return nil
	})
}

// fetchWhoisFreaks pays credits per page of 100 names. The API takes its key
// only as a parameter.
func fetchWhoisFreaks(ctx context.Context, q *sourceQuery) error {
	const (
		maxPages   = 100
		maxRetries = 3
		parallel   = 4
	)
	type answer struct {
		Status     *bool  `json:"status"`
		Message    string `json:"message"`
		TotalPages int    `json:"total_pages"`
		Subdomains []struct {
			Subdomain string `json:"subdomain"`
		} `json:"subdomains"`
	}
	ask := func(q *sourceQuery, page int) (d answer, wait time.Duration, err error) {
		err = q.withKeys(func(key string) error {
			if err := q.pace.wait(ctx); err != nil {
				return err
			}
			v := url.Values{"apiKey": {key}, "domain": {q.domain}, "page": {strconv.Itoa(page)}}
			body, h, err := getWithHeader(ctx, q.http, "https://api.whoisfreaks.com/v1.0/subdomains?"+v.Encode(), nil)
			if err != nil {
				// Nanoseconds until the window resets. A refused request is free.
				if ns, perr := strconv.ParseInt(h.Get("X-Ratelimit-Remaining-Time"), 10, 64); perr == nil && ns >= 0 {
					wait = time.Duration(ns) + 250*time.Millisecond
				}
				return err
			}
			return json.Unmarshal(body, &d)
		})
		return d, wait, err
	}
	read := func(q *sourceQuery, page int) (total int, err error) {
		d, wait, err := ask(q, page)
		for retries := 0; statusCode(err) == http.StatusTooManyRequests && wait > 0 && wait <= 65*time.Second && retries < maxRetries; retries++ {
			if !sleep(ctx, wait) {
				return 0, err
			}
			d, wait, err = ask(q, page)
		}
		if statusCode(err) == http.StatusNotFound {
			return 0, errDone
		}
		if err != nil {
			return 0, err
		}
		if d.Status != nil && !*d.Status {
			return 0, fmt.Errorf("the service refused: %s", cmp.Or(d.Message, "no reason given"))
		}
		if d.Status == nil && d.Subdomains == nil {
			return 0, errUnexpectedAnswer
		}
		for _, s := range d.Subdomains {
			q.emit(s.Subdomain)
		}
		if len(d.Subdomains) == 0 {
			return 0, errDone
		}
		return d.TotalPages, nil
	}
	return q.numberedPages(parallel, maxPages, read)
}

// numberedPages reads the first page, which says how many there are, and then
// the others, at most n at a time. read returns errDone for one past the end.
func (q *sourceQuery) numberedPages(n, maxPages int, read func(q *sourceQuery, page int) (total int, err error)) error {
	total, err := read(q, 1)
	if errors.Is(err, errDone) {
		return nil
	}
	if err != nil {
		return err
	}
	var rest []int
	for page := 2; page <= min(total, maxPages); page++ {
		rest = append(rest, page)
	}
	err = eachOf(q, n, rest, anyError, func(q *sourceQuery, page int) error {
		_, err := read(q, page)
		return err
	})
	if err == nil && total > maxPages {
		err = errMorePages(maxPages)
	}
	return err
}

// fetchGitLab searches gitlab.com. Anyone may search projects, whose
// descriptions and READMEs name hosts; a token adds user profiles and, on a
// Premium plan, the code itself.
func fetchGitLab(ctx context.Context, q *sourceQuery) error {
	const (
		api          = "https://gitlab.com/api/v4/"
		perPage      = 100
		maxPages     = 5
		fileParallel = 5
	)
	token := func(q *sourceQuery) map[string]string {
		if q.key() == "" {
			return nil
		}
		return map[string]string{"PRIVATE-TOKEN": q.key()}
	}
	type item struct {
		// A project of the projects search. The README is null without one.
		ID            int64           `json:"id"`
		DefaultBranch string          `json:"default_branch"`
		Readme        json.RawMessage `json:"readme_url"`
		// A file of the code search.
		ProjectID int64  `json:"project_id"`
		Path      string `json:"path"`
		Ref       string `json:"ref"`
	}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex // seen and fileErr
		seen    = map[string]bool{}
		fileErr error
		limited atomic.Bool
		slots   = make(chan struct{}, fileParallel)
	)
	// The files are read alongside the searches, which are paced on their own.
	readFile := func(q *sourceQuery, u string) {
		slots <- struct{}{}
		defer func() { <-slots }()
		if limited.Load() {
			return
		}
		err := gitlabFilePace.wait(ctx)
		if err == nil {
			var body []byte
			body, err = get(ctx, q.http, u, token(q), maxSourceFile)
			if statusCode(err) == http.StatusNotFound || statusCode(err) == http.StatusForbidden {
				return // gone, or a repository closed to this user
			}
			q.emitHostsIn(decodeEscapes(string(body)))
		}
		if err != nil {
			if rateLimited(err) {
				limited.Store(true)
			}
			mu.Lock()
			fileErr = cmp.Or(fileErr, err)
			mu.Unlock()
		}
	}
	type scope struct{ name, path, params string }
	search := func(q *sourceQuery, s scope) error {
		for page := 1; page <= maxPages; page++ {
			u := fmt.Sprintf("%s%s?%ssearch=%s&per_page=%d&page=%d", api, s.path, s.params, url.QueryEscape(q.domain), perPage, page)
			var body []byte
			if err := q.withKeys(func(string) (err error) {
				body, err = q.get(ctx, u, token(q))
				return err
			}); err != nil {
				return fmt.Errorf("%s: %w", s.name, err)
			}
			var items []item
			if err := json.Unmarshal(body, &items); err != nil {
				return fmt.Errorf("%s: %w", s.name, err)
			}
			q.emitHostsIn(decodeEscapes(string(body)))
			for _, it := range items {
				id, file, ref := it.ID, readmeFile(it.Readme, it.DefaultBranch), it.DefaultBranch
				if s.path == "search" {
					id, file, ref = it.ProjectID, it.Path, it.Ref
				}
				if s.path == "users" || id == 0 || file == "" || ref == "" {
					continue
				}
				u := fmt.Sprintf("%sprojects/%d/repository/files/%s/raw?ref=%s", api, id, url.PathEscape(file), url.QueryEscape(ref))
				mu.Lock()
				again := seen[u]
				seen[u] = true
				mu.Unlock()
				if !again {
					reader := *q
					wg.Go(func() { readFile(&reader, u) })
				}
			}
			if len(items) < perPage {
				return nil
			}
		}
		return fmt.Errorf("%s: %w", s.name, errMorePages(maxPages))
	}
	scopes := []scope{{"projects", "projects", ""}}
	if len(q.keys) > 0 {
		scopes = append(scopes, scope{"users", "users", ""}, scope{"code search (needs a Premium plan)", "search", "scope=blobs&"})
	}
	err := eachOf(q, len(scopes), scopes, func(error) bool { return false }, search)
	wg.Wait()
	if fileErr != nil {
		err = errors.Join(err, fmt.Errorf("files: %w", fileErr))
	}
	return err
}

// gitlabFilePace spaces the file reads of all domains. Together with the
// searches they stay under the 500 requests a minute that gitlab.com allows one
// address: https://docs.gitlab.com/user/gitlab_com/rate_limits/
var gitlabFilePace = &pacer{every: 150 * time.Millisecond}

// readmeFile is the path of a project's README, from its page's address
// https://gitlab.com/<project>/-/blob/<branch>/<path>, or "" if it has none.
func readmeFile(readmeURL json.RawMessage, branch string) string {
	if string(readmeURL) == "null" {
		return ""
	}
	var link string
	if json.Unmarshal(readmeURL, &link) == nil {
		if u, err := url.Parse(link); err == nil {
			if _, file, ok := strings.Cut(u.Path, "/-/blob/"+branch+"/"); ok {
				return file
			}
		}
	}
	return "README.md"
}

// maxSourceFile bounds one source file read; GitHub indexes files up to 384 KB.
const maxSourceFile = 4 << 20

// fetchBuiltWith reads the paths BuiltWith knows. The API reports a bad key with
// status 200, and takes the key only as a parameter.
func fetchBuiltWith(ctx context.Context, q *sourceQuery) error {
	return q.withKeys(func(key string) error {
		var d struct {
			Results []struct {
				Result struct {
					Paths []struct {
						Domain    string
						SubDomain string
					}
				}
			}
			Errors []struct{ Message string }
		}
		v := url.Values{"KEY": {key}, "LOOKUP": {q.domain}}
		if err := q.getJSON(ctx, "https://api.builtwith.com/v21/api.json?HIDETEXT=yes&HIDEDL=yes&NOLIVE=yes&NOMETA=yes&NOPII=yes&NOATTR=yes&"+v.Encode(), nil, &d); err != nil {
			return err
		}
		for _, r := range d.Results {
			for _, p := range r.Result.Paths {
				q.emit(p.SubDomain + "." + p.Domain)
			}
		}
		if len(d.Errors) > 0 {
			return fmt.Errorf("the service refused: %s", d.Errors[0].Message)
		}
		return nil
	})
}

// fetchChaos reads the Chaos dataset.
func fetchChaos(ctx context.Context, q *sourceQuery) error {
	var d struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := q.getJSONKeyed(ctx, "https://dns.projectdiscovery.io/dns/"+url.PathEscape(q.domain)+"/subdomains", "Authorization", "", &d); err != nil {
		return err
	}
	if d.Subdomains == nil {
		return errUnexpectedAnswer
	}
	for _, s := range d.Subdomains {
		q.emit(s + "." + q.domain)
	}
	return nil
}

// fetchHackerTarget lists the known hosts and the PTR records under the domain,
// as "host,address" lines. A used-up quota is an
// "API count exceeded" line with status 200.
func fetchHackerTarget(ctx context.Context, q *sourceQuery) error {
	return eachOf(q, 2, []string{"hostsearch", "reversedns"}, anyError, func(q *sourceQuery, path string) error {
		return q.withKeys(func(key string) error {
			var headers map[string]string
			if key != "" {
				headers = map[string]string{"X-API-Key": key}
			}
			body, err := q.get(ctx, "https://api.hackertarget.com/"+path+"/?q="+url.QueryEscape(q.domain), headers)
			if err != nil {
				return err
			}
			text := strings.TrimSpace(string(body))
			first, _, _ := strings.Cut(text, "\n")
			switch lower := strings.ToLower(first); {
			case strings.Contains(first, ","):
				q.emitHostsIn(text)
			case strings.HasPrefix(lower, "api count exceeded"):
				return fmt.Errorf("%w: %s", statusError{host: "api.hackertarget.com", code: http.StatusTooManyRequests}, first)
			case text != "" && !strings.HasPrefix(lower, "no "): // "No DNS A records found"
				return fmt.Errorf("the service refused: %.200s", first)
			}
			return nil
		})
	})
}

// fetchReconeer needs a key: the service no longer answers without one.
func fetchReconeer(ctx context.Context, q *sourceQuery) error {
	var d struct {
		Subdomains []struct {
			Subdomain string `json:"subdomain"`
		} `json:"subdomains"`
	}
	if err := q.getJSONKeyed(ctx, "https://www.reconeer.com/api/domain/"+url.PathEscape(q.domain), "X-API-KEY", "", &d); err != nil {
		return err
	}
	for _, s := range d.Subdomains {
		q.emit(s.Subdomain)
	}
	return nil
}

// fetchRobtex reads passive DNS: the domain's records, then the names on each
// of its addresses. An address that fails does not end the lookup.
func fetchRobtex(ctx context.Context, q *sourceQuery) error {
	type record struct {
		Name string `json:"rrname"`
		Data string `json:"rrdata"`
		Type string `json:"rrtype"`
		Last int64  `json:"time_last"`
	}
	lookup := func(q *sourceQuery, path string) ([]record, error) {
		var body []byte
		err := q.withKeys(func(key string) (err error) {
			u := "https://freeapi.robtex.com/pdns/" + path
			if key != "" {
				u = "https://proapi.robtex.com/pdns/" + path + "?key=" + url.QueryEscape(key)
			}
			body, err = q.get(ctx, u, nil)
			return err
		})
		if err != nil {
			return nil, err
		}
		var out []record
		for line := range strings.Lines(string(body)) {
			if line = strings.TrimSpace(line); line == "" || line == "[]" {
				continue
			}
			var r record
			if err := json.Unmarshal([]byte(line), &r); err != nil {
				return out, err
			}
			q.emit(r.Name)
			q.emit(r.Data)
			out = append(out, r)
		}
		return out, nil
	}
	records, err := lookup(q, "forward/"+url.PathEscape(q.domain))
	// The free API answers 10 requests an hour: the newest addresses first.
	slices.SortStableFunc(records, func(a, b record) int { return cmp.Compare(b.Last, a.Last) })
	most, addresses := 5, []string{}
	if len(q.keys) > 0 {
		most = 100
	}
	for _, r := range records {
		if len(addresses) < most && (r.Type == "A" || r.Type == "AAAA") && !slices.Contains(addresses, r.Data) {
			addresses = append(addresses, r.Data)
		}
	}
	return errors.Join(err, eachOf(q, 5, addresses, rateLimited, func(q *sourceQuery, address string) error {
		_, err := lookup(q, "reverse/"+url.PathEscape(address))
		return err
	}))
}

// apexOf is the domain a registry sells, skipping private suffixes such as
// github.io.
func apexOf(domain string) string {
	suffix, icann := publicsuffix.PublicSuffix(domain)
	for !icann && strings.Contains(suffix, ".") {
		_, parent, _ := strings.Cut(suffix, ".")
		suffix, icann = publicsuffix.PublicSuffix(parent)
	}
	rest, ok := strings.CutSuffix(domain, "."+suffix)
	if !ok {
		return domain
	}
	return rest[strings.LastIndex(rest, ".")+1:] + "." + suffix
}

// fetchSecurityTrails scrolls through the domain list, or, where the plan does
// not include it, reads the capped subdomain list. The latter answers for the
// registrable domain whatever is asked: its labels go before
// that one, never before a deeper domain that was asked about.
func fetchSecurityTrails(ctx context.Context, q *sourceQuery) error {
	const (
		api      = "https://api.securitytrails.com/v1/"
		maxPages = 100
	)
	apex, scroll := apexOf(q.domain), ""
	listURL := api + "domain/" + url.PathEscape(apex) + "/subdomains"
	if !slices.ContainsFunc(q.keys, func(key string) bool { _, no := securityTrailsNoList.Load(key); return !no }) {
		return securityTrailsList(ctx, q, listURL, apex)
	}
	for range maxPages {
		var d struct {
			Meta struct {
				ScrollID string `json:"scroll_id"`
			} `json:"meta"`
			Records []struct {
				Hostname string `json:"hostname"`
			} `json:"records"`
		}
		forbidden := false
		err := q.withKeys(func(key string) error {
			headers := map[string]string{"APIKEY": key}
			var err error
			if scroll != "" {
				err = q.getJSON(ctx, api+"scroll/"+url.PathEscape(scroll), headers, &d)
			} else {
				err = q.postJSON(ctx, api+"domains/list?include_ips=false&scroll=true", headers,
					map[string]string{"query": "apex_domain='" + apex + "'"}, &d)
			}
			if statusCode(err) == http.StatusForbidden && scroll == "" {
				forbidden = true
				securityTrailsNoList.Store(key, true)
			}
			return err
		})
		if err != nil && forbidden {
			return securityTrailsList(ctx, q, listURL, apex)
		}
		if err != nil {
			return err
		}
		for _, r := range d.Records {
			q.emit(r.Hostname)
		}
		if d.Meta.ScrollID == "" || len(d.Records) == 0 {
			return nil
		}
		scroll = d.Meta.ScrollID
	}
	return errMorePages(maxPages)
}

// securityTrailsNoList holds the keys whose plan has no domain list, so that the
// next domain does not ask for it.
var securityTrailsNoList sync.Map

func securityTrailsList(ctx context.Context, q *sourceQuery, listURL, apex string) error {
	var d struct {
		Meta struct {
			LimitReached bool `json:"limit_reached"`
		} `json:"meta"`
		Count      int      `json:"subdomain_count"`
		Subdomains []string `json:"subdomains"`
	}
	if err := q.getJSONKeyed(ctx, listURL, "APIKEY", "", &d); err != nil {
		return err
	}
	for _, label := range d.Subdomains {
		q.emit(strings.TrimSuffix(label, ".") + "." + apex)
	}
	if d.Meta.LimitReached {
		return fmt.Errorf("the plan limits the answer to %d of %d names", len(d.Subdomains), d.Count)
	}
	return nil
}

var siteDossierNext = regexp.MustCompile(`<a href="(/parentdomain/[^"]+)"><b>`)

// fetchSiteDossier follows the site's pages of 100 hosts.
func fetchSiteDossier(ctx context.Context, q *sourceQuery) error {
	const maxPages = 20
	path, seen := "/parentdomain/"+url.PathEscape(q.domain), map[string]bool{}
	for range maxPages {
		seen[path] = true
		// The site has no HTTPS.
		body, err := q.get(ctx, "http://www.sitedossier.com"+path, nil)
		if statusCode(err) == http.StatusNotFound {
			return nil
		}
		if err != nil {
			return err
		}
		if !bytes.Contains(body, []byte("Parent domain: ")) {
			return errUnexpectedAnswer
		}
		q.emitHostsIn(string(body))
		next := siteDossierNext.FindSubmatch(body)
		if next == nil || seen[string(next[1])] {
			return nil
		}
		path = string(next[1])
	}
	return errMorePages(maxPages)
}

// fetchURLScan looks for scans of the domain's own hosts. A plain
// domain: search also returns every site that merely contacted the domain.
func fetchURLScan(ctx context.Context, q *sourceQuery) error {
	const maxPages = 10
	field := "domain"
	if apexOf(q.domain) == q.domain {
		field = "apexDomain"
	}
	size := "100" // the anonymous limit
	if len(q.keys) > 0 {
		size = "1000"
	}
	v := url.Values{"q": {fmt.Sprintf("page.%s:%s OR task.%s:%s", field, q.domain, field, q.domain)}, "size": {size}}
	read := 0
	for range maxPages {
		type place struct{ Domain, URL string }
		var d struct {
			Results []struct {
				Page, Task place
				Sort       []json.RawMessage
			} `json:"results"`
			// HasMore says that Total is cut off, not that a page follows.
			HasMore bool `json:"has_more"`
			Total   int  `json:"total"`
		}
		if err := q.getJSONKeyed(ctx, "https://urlscan.io/api/v1/search/?"+v.Encode(), "api-key", "", &d); err != nil {
			return err
		}
		if d.Results == nil {
			return errUnexpectedAnswer
		}
		var after []string
		for _, r := range d.Results {
			for _, p := range []place{r.Page, r.Task} {
				q.emit(p.Domain)
				if u, err := url.Parse(p.URL); err == nil {
					q.emit(u.Hostname())
				}
			}
			after = after[:0]
			for _, s := range r.Sort {
				after = append(after, strings.Trim(string(s), `"`))
			}
		}
		read += len(d.Results)
		if (!d.HasMore && read >= d.Total) || len(after) == 0 {
			return nil
		}
		v.Set("search_after", strings.Join(after, ","))
	}
	return errMorePages(maxPages)
}

var errTooLong = errors.New("the answer is too long; more results exist")

// emitArchived reports the hosts of an archive's URL list as it arrives, also
// when an error cuts it short. It returns the end of the list.
func (q *sourceQuery) emitArchived(ctx context.Context, rawURL string) (tail []byte, err error) {
	// tailSize is what is held back for the caller: longer than any resume key.
	const tailSize, chunk = 64 << 10, 128 << 10
	body, err := q.open(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	defer func() { _ = body.Close() }()
	emit := func(b []byte) { q.emitHostsIn(decodeEscapes(string(b))) }
	var buf []byte
	for read := 0; ; {
		buf = slices.Grow(buf, chunk)
		n, err := body.Read(buf[len(buf):cap(buf)])
		buf, read = buf[:len(buf)+n], read+n
		if err == nil && read >= maxBody {
			err = errTooLong
		}
		if err != nil {
			emit(buf)
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return buf, err
		}
		if len(buf) < tailSize+chunk {
			continue
		}
		if end := bytes.LastIndexByte(buf[:len(buf)-tailSize], '\n') + 1; end > 0 {
			emit(buf[:end])
			buf = append(buf[:0], buf[end:]...)
		}
	}
}

// fetchWaybackArchive pages through the Wayback Machine's index.
func fetchWaybackArchive(ctx context.Context, q *sourceQuery) error {
	const (
		maxPages = 40
		pageSize = 50000
	)
	key := ""
	for range maxPages {
		u := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=*.%s/*&output=txt&fl=original&collapse=urlkey&showResumeKey=true&limit=%d", q.domain, pageSize)
		if key != "" {
			u += "&resumeKey=" + key // printed URL-encoded, wanted back as printed
		}
		tail, err := q.emitArchived(ctx, u)
		if err != nil {
			return err
		}
		// The key follows the rows and a blank line.
		next := ""
		if tail = bytes.TrimSpace(tail); bytes.Contains(tail, []byte("\n\n")) {
			next = string(tail[bytes.LastIndex(tail, []byte("\n\n"))+2:])
		}
		if next == "" || next == key {
			return nil
		}
		key = next
	}
	return errMorePages(maxPages)
}

type commonCrawlIndex struct {
	ID  string `json:"id"`
	API string `json:"cdx-api"`
}

// commonCrawl is what all domains share: the index takes one request at a time,
// and blocks for hours whoever keeps asking after a refusal.
var commonCrawl = struct {
	turn    chan struct{} // holds a value while a request runs
	indexes []commonCrawlIndex
	listed  time.Time
	refusal error
	refused time.Time
}{turn: make(chan struct{}, 1)}

// commonCrawlTurn runs ask when no other request runs, unless the index has
// refused one within the last hour.
func commonCrawlTurn(ctx context.Context, ask func() error) error {
	c := &commonCrawl
	select {
	case c.turn <- struct{}{}:
		defer func() { <-c.turn }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if c.refusal != nil && time.Since(c.refused) < time.Hour {
		return fmt.Errorf("not asked, since the index refused an earlier request: %w", c.refusal)
	}
	err := ask()
	switch code := statusCode(err); {
	case code == http.StatusForbidden || code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable,
		code == 0 && !isTimeout(err) && !errors.Is(err, errTooLong) && ctx.Err() == nil:
		c.refusal, c.refused = err, time.Now()
		return fmt.Errorf("%w: %w", errRefused, err)
	}
	return err
}

var errRefused = errors.New("the index refused")

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// fetchCommonCrawl reads the newest index of each of the last five years.
// One with nothing for the domain answers 404.
func fetchCommonCrawl(ctx context.Context, q *sourceQuery) error {
	var indexes []commonCrawlIndex
	if err := commonCrawlTurn(ctx, func() error {
		c := &commonCrawl
		if time.Since(c.listed) > 24*time.Hour {
			if err := q.getJSON(ctx, "https://index.commoncrawl.org/collinfo.json", nil, &c.indexes); err != nil {
				return err
			}
			c.listed = time.Now()
		}
		indexes = c.indexes
		return nil
	}); err != nil {
		return err
	}
	var errs []error
	for i := range 5 {
		year := strconv.Itoa(time.Now().Year() - i)
		at := slices.IndexFunc(indexes, func(idx commonCrawlIndex) bool { return strings.Contains(idx.ID, year) }) // newest first
		if at < 0 {
			continue
		}
		err := commonCrawlTurn(ctx, func() error {
			_, err := q.emitArchived(ctx, indexes[at].API+"?output=json&fl=url&url=*."+q.domain)
			return err
		})
		if statusCode(err) != http.StatusNotFound {
			errs = append(errs, err)
		}
		if errors.Is(err, errRefused) || ctx.Err() != nil {
			break
		}
	}
	return errors.Join(errs...)
}

// fetchWindvane pages through the list. A refusal is a code with status 200.
func fetchWindvane(ctx context.Context, q *sourceQuery) error {
	const (
		maxPages = 100
		perPage  = 1000
	)
	return q.numberedPages(3, maxPages, func(q *sourceQuery, page int) (int, error) {
		var d struct {
			Code int
			Msg  string
			Data struct {
				List []struct{ Domain string }
				Page struct {
					Total json.RawMessage
				} `json:"page_response"`
			}
		}
		err := q.withKeys(func(key string) error {
			return q.postJSON(ctx, "https://windvane.lichoin.com/trpc.backendhub.public.WindvaneService/ListSubDomain",
				map[string]string{"X-Api-Key": key},
				map[string]any{"domain": q.domain, "page_request": map[string]int{"page": page, "count": perPage}}, &d)
		})
		if err != nil {
			return 0, err
		}
		if d.Code != 0 {
			return 0, fmt.Errorf("the service refused with code %d: %s", d.Code, d.Msg)
		}
		if len(d.Data.List) == 0 {
			return 0, errDone
		}
		for _, r := range d.Data.List {
			q.emit(r.Domain)
		}
		// A number, or one in quotes.
		total, _ := strconv.Atoi(strings.Trim(string(d.Data.Page.Total), `"`))
		return (total + perPage - 1) / perPage, nil
	})
}
