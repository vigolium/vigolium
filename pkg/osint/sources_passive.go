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
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"golang.org/x/net/publicsuffix"
)

// passiveSources are passive DNS, certificate, archive and code sources.
var passiveSources = []nativeSource{
	{name: "gitlab", key: subscraping.OptionalKey, every: 1500 * time.Millisecond, fetch: fetchGitLab},
	{name: "hexawatch", key: subscraping.OptionalKey, every: time.Second, fetch: fetchHexawatch},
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

// getWithHeader is get for the services that put paging or rate limits in the
// answer's headers. It does not wait for the source's turn.
func (q *sourceQuery) getWithHeader(ctx context.Context, rawURL string, headers map[string]string) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := q.http.Do(req)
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

var percentEscape = regexp.MustCompile(`%[0-9a-fA-F]{2}`)

// decodeEscapes undoes up to three layers of URL escapes, leaving malformed
// ones: url.QueryUnescape gives up on the whole text at the first of those.
func decodeEscapes(text string) string {
	for range 3 {
		decoded := percentEscape.ReplaceAllStringFunc(text, func(e string) string {
			b, _ := strconv.ParseUint(e[1:], 16, 8)
			return string([]byte{byte(b)})
		})
		if decoded == text {
			break
		}
		text = decoded
	}
	return text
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
	for _, path := range []string{"domain", "domain/urls"} {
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
		if string(d.Data) == "null" {
			return nil // unknown domain
		}
		q.emitHostsIn(string(d.Data))
	}
	return nil
}

// fetchWhoisFreaks pays credits per page of 100 names. The API takes its key
// only as a parameter.
func fetchWhoisFreaks(ctx context.Context, q *sourceQuery) error {
	const (
		maxPages   = 100
		maxRetries = 3
	)
	type answer struct {
		Status     *bool  `json:"status"`
		Message    string `json:"message"`
		TotalPages int    `json:"total_pages"`
		Subdomains []struct {
			Subdomain string `json:"subdomain"`
		} `json:"subdomains"`
	}
	ask := func(page int) (d answer, wait time.Duration, err error) {
		err = q.withKeys(func(key string) error {
			if err := q.pace.wait(ctx); err != nil {
				return err
			}
			v := url.Values{"apiKey": {key}, "domain": {q.domain}, "page": {strconv.Itoa(page)}}
			body, h, err := q.getWithHeader(ctx, "https://api.whoisfreaks.com/v1.0/subdomains?"+v.Encode(), nil)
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
	for page, retries := 1, 0; page <= maxPages; page++ {
		d, wait, err := ask(page)
		for ; statusCode(err) == http.StatusTooManyRequests && wait > 0 && wait <= 65*time.Second && retries < maxRetries; retries++ {
			if !sleep(ctx, wait) {
				return err
			}
			d, wait, err = ask(page)
		}
		if statusCode(err) == http.StatusNotFound {
			return nil
		}
		if err != nil {
			return err
		}
		if d.Status != nil && !*d.Status {
			return fmt.Errorf("the service refused: %s", cmp.Or(d.Message, "no reason given"))
		}
		if d.Status == nil && d.Subdomains == nil {
			return errUnexpectedAnswer
		}
		for _, s := range d.Subdomains {
			q.emit(s.Subdomain)
		}
		if len(d.Subdomains) == 0 || page >= d.TotalPages {
			return nil
		}
	}
	return errMorePages(maxPages)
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
	var (
		mu    sync.Mutex
		files = map[string]bool{}
		// Files have a much higher limit than searches.
		filePace = &pacer{every: q.pace.every / 10}
		errs     []error
	)
	token := func(key string) map[string]string {
		if key == "" {
			return nil
		}
		return map[string]string{"PRIVATE-TOKEN": key}
	}
	emitText := func(text string) {
		mu.Lock()
		defer mu.Unlock()
		q.emitHostsIn(decodeEscapes(text))
	}
	type item struct {
		// A project of the projects search.
		ID            int64  `json:"id"`
		DefaultBranch string `json:"default_branch"`
		// A file of the code search.
		ProjectID int64  `json:"project_id"`
		Path      string `json:"path"`
		Ref       string `json:"ref"`
	}
	readFiles := func(urls []string) error {
		key := token(q.key())
		return forEachParallel(fileParallel, urls, func(u string) error {
			if err := filePace.wait(ctx); err != nil {
				return err
			}
			body, err := get(ctx, q.http, u, key, maxSourceFile)
			if statusCode(err) == http.StatusNotFound || statusCode(err) == http.StatusForbidden {
				return nil // no README, or a repository closed to this user
			}
			emitText(string(body))
			return err
		})
	}
	search := func(path, scope string) error {
		for page := 1; page <= maxPages; page++ {
			u := fmt.Sprintf("%s%s?%ssearch=%s&per_page=%d&page=%d", api, path, scope, url.QueryEscape(q.domain), perPage, page)
			var body []byte
			if err := q.withKeys(func(key string) (err error) {
				body, err = q.get(ctx, u, token(key))
				return err
			}); err != nil {
				return err
			}
			var items []item
			if err := json.Unmarshal(body, &items); err != nil {
				return err
			}
			emitText(string(body))
			var urls []string
			for _, it := range items {
				id, file, ref := it.ID, "README.md", it.DefaultBranch
				if path == "search" {
					id, file, ref = it.ProjectID, it.Path, it.Ref
				}
				u := fmt.Sprintf("%sprojects/%d/repository/files/%s/raw?ref=%s", api, id, url.PathEscape(file), url.QueryEscape(ref))
				if path != "users" && id != 0 && file != "" && ref != "" && !files[u] {
					files[u] = true
					urls = append(urls, u)
				}
			}
			if err := readFiles(urls); err != nil {
				return err
			}
			if len(items) < perPage {
				return nil
			}
		}
		return errMorePages(maxPages)
	}
	if err := search("projects", ""); err != nil {
		errs = append(errs, fmt.Errorf("projects: %w", err))
	}
	if len(q.keys) > 0 {
		if err := search("users", ""); err != nil {
			errs = append(errs, fmt.Errorf("users: %w", err))
		}
		if err := search("search", "scope=blobs&"); err != nil {
			errs = append(errs, fmt.Errorf("code search (needs a Premium plan): %w", err))
		}
	}
	return errors.Join(errs...)
}

// maxSourceFile bounds one source file read; GitHub indexes files up to 384 KB.
const maxSourceFile = 4 << 20

// forEachParallel runs f over in, at most n at a time, and returns the first
// error once all have ended.
func forEachParallel(n int, in []string, f func(string) error) error {
	var (
		wg    sync.WaitGroup
		once  sync.Once
		first error
		slots = make(chan struct{}, n)
	)
	for _, s := range in {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if err := f(s); err != nil {
				once.Do(func() { first = err })
			}
		})
	}
	wg.Wait()
	return first
}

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

// fetchHackerTarget lists the known hosts, then the PTR records under the domain,
// as "host,address" lines. A used-up quota is an
// "API count exceeded" line with status 200.
func fetchHackerTarget(ctx context.Context, q *sourceQuery) error {
	for _, path := range []string{"hostsearch", "reversedns"} {
		err := q.withKeys(func(key string) error {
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
		if err != nil {
			return err
		}
	}
	return nil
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
	lookup := func(path string) ([]record, error) {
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
	records, err := lookup("forward/" + url.PathEscape(q.domain))
	errs := []error{err}
	// The free API answers 10 requests an hour: the newest addresses first.
	slices.SortStableFunc(records, func(a, b record) int { return cmp.Compare(b.Last, a.Last) })
	left, asked := 5, map[string]bool{}
	if len(q.keys) > 0 {
		left = 100
	}
	for _, r := range records {
		if left == 0 || (r.Type != "A" && r.Type != "AAAA") || asked[r.Data] {
			continue
		}
		left--
		asked[r.Data] = true
		if _, err := lookup("reverse/" + url.PathEscape(r.Data)); err != nil {
			errs = append(errs, err)
			if ctx.Err() != nil || statusCode(err) == http.StatusTooManyRequests {
				break
			}
		}
	}
	return errors.Join(errs...)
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
			forbidden = forbidden || statusCode(err) == http.StatusForbidden
			return err
		})
		if err != nil && forbidden && scroll == "" {
			return securityTrailsList(ctx, q, api+"domain/"+url.PathEscape(apex)+"/subdomains", apex)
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

// emitArchived reports the hosts of an archive's URL list. The body can come
// with an error that cut it short.
func (q *sourceQuery) emitArchived(body []byte, err error) error {
	q.emitHostsIn(decodeEscapes(string(body)))
	if err == nil && len(body) == maxBody {
		return errors.New("the answer is too long; more results exist")
	}
	return err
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
		body, err := q.get(ctx, u, nil)
		if statusCode(err) != http.StatusOK && statusCode(err) != 0 {
			return err
		}
		// The key follows the rows and a blank line.
		rows, next := body, ""
		if i := bytes.LastIndex(bytes.TrimSpace(body), []byte("\n\n")); err == nil && i >= 0 {
			rows, next = body[:i], strings.TrimSpace(string(body[i:]))
		}
		if err := q.emitArchived(rows, err); err != nil {
			return err
		}
		if next == "" || next == key {
			return nil
		}
		key = next
	}
	return errMorePages(maxPages)
}

// fetchCommonCrawl reads the newest index of each of the last five years.
// One with nothing for the domain answers 404.
func fetchCommonCrawl(ctx context.Context, q *sourceQuery) error {
	var indexes []struct {
		ID  string `json:"id"`
		API string `json:"cdx-api"`
	}
	if err := q.getJSON(ctx, "https://index.commoncrawl.org/collinfo.json", nil, &indexes); err != nil {
		return err
	}
	var errs []error
	refused := false
	for i := range 5 {
		year := strconv.Itoa(time.Now().Year() - i)
		for _, idx := range indexes { // newest first
			if !strings.Contains(idx.ID, year) {
				continue
			}
			body, err := q.get(ctx, idx.API+"?output=json&fl=url&url=*."+q.domain, nil)
			switch statusCode(err) {
			case http.StatusNotFound:
			case http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable:
				errs, refused = append(errs, err), true
			case http.StatusOK, 0:
				var ne net.Error
				timedOut := errors.As(err, &ne) && ne.Timeout()
				refused = err != nil && !timedOut
				errs = append(errs, q.emitArchived(body, err))
			default:
				errs = append(errs, err)
			}
			break
		}
		// The index blocks for hours whoever keeps asking after a refusal.
		if refused || ctx.Err() != nil {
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
	for page := 1; page <= maxPages; page++ {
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
			return err
		}
		if d.Code != 0 {
			return fmt.Errorf("the service refused with code %d: %s", d.Code, d.Msg)
		}
		for _, r := range d.Data.List {
			q.emit(r.Domain)
		}
		// A number, or one in quotes.
		total, _ := strconv.Atoi(strings.Trim(string(d.Data.Page.Total), `"`))
		if len(d.Data.List) == 0 || page*perPage >= total {
			return nil
		}
	}
	return errMorePages(maxPages)
}
