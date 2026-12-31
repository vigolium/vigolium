package osint

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// apiSources are subdomain sources with a JSON API. Where an answer mixes host names with links,
// addresses and certificates, every name under the domain in it is taken.
//
// Documented limits: Arquivo.pt 250 requests a minute (github.com/arquivo/pwa-technologies/wiki/APIs),
// Censys 25 a second (docs.censys.com/reference/get-started), Hunter 500 a minute
// (hunter.io/api-documentation/v2), Netlas 60 a minute (docs.netlas.io/automation), SecurityScorecard
// 5,000 an hour (securityscorecard.readme.io/docs/rate-limits), Shodan one a second (account.shodan.io/billing),
// Tomba three a second on its smallest paid plan (tomba.io/api), WhoisXML API 30 a second.
var apiSources = []nativeSource{
	{name: "apisguru", key: subscraping.NoKey, every: 100 * time.Millisecond, fetch: fetchAPIsGuru},
	{name: "arquivo", key: subscraping.NoKey, every: 300 * time.Millisecond, fetch: fetchArquivo},
	{name: "criminalip", key: subscraping.RequiredKey, slow: true, every: time.Second, fetch: fetchCriminalIP},
	{name: "hunter", key: subscraping.RequiredKey, slow: true, every: 200 * time.Millisecond, fetch: fetchHunter},
	{name: "hunterhow", key: subscraping.RequiredKey, every: 2 * time.Second, fetch: fetchHunterHow},
	{name: "jsmon", key: subscraping.RequiredKey, every: time.Second, fetch: fetchJSMon},
	{name: "otilabs", key: subscraping.RequiredKey, every: time.Second, fetch: fetchOTILabs},
	{name: "securityscorecard", key: subscraping.RequiredKey, every: 750 * time.Millisecond, fetch: fetchSecurityScorecard},
	{name: "sherlockeye", key: subscraping.RequiredKey, slow: true, every: time.Second, fetch: fetchSherlockeye},
	{name: "subdomainapi", key: subscraping.NoKey, every: time.Second, fetch: fetchSubdomainAPI},
	{name: "tomba", key: subscraping.RequiredKey, slow: true, every: time.Second, fetch: fetchTomba},

	{name: "censys", key: subscraping.RequiredKey, every: 100 * time.Millisecond, fetch: fetchCensys},
	{name: "netlas", key: subscraping.RequiredKey, every: time.Second, fetch: fetchNetlas},
	{name: "onyphe", key: subscraping.RequiredKey, every: time.Second, fetch: fetchOnyphe},
	{name: "scanmalware", key: subscraping.NoKey, every: time.Second, fetch: fetchScanMalware},
	{name: "shodan", key: subscraping.RequiredKey, every: time.Second, fetch: fetchShodan},
	{name: "whoisxmlapi", key: subscraping.RequiredKey, every: 50 * time.Millisecond, fetch: fetchWhoisXML},
	{name: "zoomeyeapi", key: subscraping.RequiredKey, every: time.Second, fetch: fetchZoomEye},
}

// patient returns q with room for an answer that takes the service up to d.
func patient(q *sourceQuery, d time.Duration) *sourceQuery {
	p, c := *q, *q.http
	if c.Timeout > 0 {
		c.Timeout = max(c.Timeout, d)
	}
	p.http = &c
	return &p
}

// postTo sends in as JSON and returns the answer.
func postTo(ctx context.Context, q *sourceQuery, rawURL string, headers map[string]string, in any) ([]byte, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	out, err := q.send(req)
	if statusCode(err) == http.StatusCreated {
		err = nil
	}
	return out, err
}

// inParallel runs independent requests of one source side by side and joins
// their errors in order.
func inParallel(asks ...func() error) error {
	errs := make([]error, len(asks))
	var wg sync.WaitGroup
	for i, ask := range asks {
		wg.Go(func() { errs[i] = ask() })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// errMore is the error of a source that has more than was read.
func errMore(what string, n int) error {
	return fmt.Errorf("stopped after %d %s, there are more", n, what)
}

// fetchAPIsGuru reads the OpenAPI specs the APIs.guru directory holds for the
// domain: their servers, contacts and links name hosts.
func fetchAPIsGuru(ctx context.Context, q *sourceQuery) error {
	const maxSpecs = 300
	body, err := q.get(ctx, "https://api.apis.guru/v2/"+q.domain+".json", nil)
	if statusCode(err) == http.StatusNotFound {
		return nil
	}
	if err != nil {
		return err
	}
	type version struct {
		SwaggerURL string `json:"swaggerUrl"`
	}
	var dir struct {
		APIs map[string]struct {
			version
			Preferred string             `json:"preferred"`
			Versions  map[string]version `json:"versions"`
		} `json:"apis"`
	}
	if err := json.Unmarshal(body, &dir); err != nil {
		return err
	}
	if dir.APIs == nil {
		return errors.New("no API list in the answer")
	}
	q.emitHostsIn(string(body))
	var specs []string
	for _, api := range dir.APIs {
		// Only the directory's own copies: the original may be on the target.
		spec := cmp.Or(api.SwaggerURL, api.Versions[api.Preferred].SwaggerURL)
		if strings.HasPrefix(spec, "https://api.apis.guru/v2/specs/") {
			specs = append(specs, spec)
		}
	}
	slices.Sort(specs)
	specs = slices.Compact(specs)
	var mu sync.Mutex
	var gone error
	err = eachPage(q, 0, min(len(specs), maxSpecs)-1, func(i int) (bool, error) {
		body, err := q.get(ctx, specs[i], nil)
		switch code := statusCode(err); {
		case err == nil:
			q.emitHostsIn(string(body))
		case code == http.StatusNotFound, code == http.StatusGone:
			mu.Lock()
			gone = err
			mu.Unlock()
		default:
			return true, err
		}
		return false, nil
	})
	if err == nil && len(specs) > maxSpecs {
		err = errMore("API specs", maxSpecs)
	}
	return cmp.Or(err, gone)
}

// fetchArquivo searches the Portuguese web archive. It ignores an offset and
// answers in URL order, so the pages of a busy host hide the ones after it: each
// round leaves out the hosts already seen instead.
func fetchArquivo(ctx context.Context, q *sourceQuery) error {
	const (
		limit     = 10000
		maxRounds = 6
		attempts  = 3
		busyWait  = 10 * time.Second
		// budget is for all rounds: one can take a minute on a domain whose main
		// host fills the index, and brings few names.
		budget = time.Minute
	)
	q = patient(q, budget)
	all, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	stopped := func(err error) error {
		if all.Err() != nil && ctx.Err() == nil {
			return fmt.Errorf("partial results: stopped after %s", budget)
		}
		return err
	}
	seen := []string{q.domain}
	for range maxRounds {
		alt := make([]string, len(seen))
		for i, h := range seen {
			alt[i] = strings.ReplaceAll(regexp.QuoteMeta(h), `\.`, "[.]")
		}
		v := url.Values{
			"url": {q.domain}, "matchType": {"domain"}, "output": {"json"}, "fields": {"url"}, "limit": {fmt.Sprint(limit)},
			"filter": {"!~url:^https?://(" + strings.Join(alt, "|") + ")[/:]"},
		}
		body, err := q.open(all, "https://arquivo.pt/wayback/cdx?"+v.Encode())
		// "Too busy" clears within seconds.
		for try := 1; try < attempts && statusCode(err) == http.StatusServiceUnavailable && sleep(all, busyWait); try++ {
			body, err = q.open(all, "https://arquivo.pt/wayback/cdx?"+v.Encode())
		}
		if err != nil {
			return stopped(err)
		}
		rows, known := 0, len(seen)
		for dec := json.NewDecoder(body); ; {
			var row struct {
				URL string `json:"url"`
			}
			if err := dec.Decode(&row); err != nil {
				_ = body.Close()
				if errors.Is(err, io.EOF) {
					break
				}
				return stopped(fmt.Errorf("not a capture list: %w", err))
			}
			rows++
			q.emitHostsIn(row.URL)
			if u, err := url.Parse(row.URL); err == nil {
				if h := strings.ToLower(u.Hostname()); normalizeHost(h) != "" && !slices.Contains(seen, h) {
					seen = append(seen, h)
				}
			}
		}
		if rows < limit {
			return nil
		}
		// The host list travels in the URL.
		if len(seen) == known || len(seen) > 150 {
			break
		}
	}
	return errors.New("the archive has more captures than could be read")
}

// fetchCriminalIP reads the newest scan reports Criminal IP already has.
// It never starts a new scan, which would visit the target.
func fetchCriminalIP(ctx context.Context, q *sourceQuery) error {
	const maxReports = 3
	headers := map[string]string{"x-api-key": q.key()}
	ask := func(path string, data any) error {
		var out struct {
			Status  int             `json:"status"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		}
		if err := q.getJSON(ctx, "https://api.criminalip.io/"+path, headers, &out); err != nil {
			return err
		}
		if out.Status != http.StatusOK {
			return fmt.Errorf("status %d: %s", out.Status, out.Message)
		}
		q.emitHostsIn(string(out.Data))
		return json.Unmarshal(out.Data, data)
	}
	var list struct {
		Reports []json.RawMessage `json:"reports"`
	}
	if err := ask("v1/domain/reports?query="+url.QueryEscape(q.domain), &list); err != nil {
		return err
	}
	var ids []string
	for _, raw := range list.Reports {
		var r struct {
			ScanID json.RawMessage `json:"scan_id"`
		}
		if json.Unmarshal(raw, &r) != nil || !strings.Contains(string(raw), q.domain) {
			continue
		}
		id := strings.Trim(string(r.ScanID), `"`)
		if id != "" && id != "null" && len(ids) < maxReports {
			ids = append(ids, id)
		}
	}
	return eachPage(q, 0, len(ids)-1, func(i int) (bool, error) {
		var report map[string]json.RawMessage
		return false, ask("v2/domain/report/"+url.PathEscape(ids[i]), &report)
	})
}

// fetchHunter and fetchTomba list the pages an email finder saw the domain's
// addresses on; some of those pages are the domain's own hosts.
func fetchHunter(ctx context.Context, q *sourceQuery) error {
	headers := map[string]string{"X-API-KEY": q.key()}
	return fetchEmailFinder(ctx, q, headers, 100, func(size, page int) string {
		return fmt.Sprintf("https://api.hunter.io/v2/domain-search?domain=%s&limit=%d&offset=%d", q.domain, size, page*size)
	})
}

func fetchTomba(ctx context.Context, q *sourceQuery) error {
	id, secret, ok := q.keyParts()
	if !ok {
		return errors.New("the key must be <key>:<secret>")
	}
	headers := map[string]string{"X-Tomba-Key": id, "X-Tomba-Secret": secret}
	return fetchEmailFinder(ctx, q, headers, 50, func(size, page int) string {
		return fmt.Sprintf("https://api.tomba.io/v1/domain-search?domain=%s&limit=%d&page=%d", q.domain, size, page+1)
	})
}

// fetchEmailFinder pages through an email finder. A page costs a search, and
// free plans refuse pages of more than ten.
func fetchEmailFinder(ctx context.Context, q *sourceQuery, headers map[string]string, size int, pageURL func(size, page int) string) error {
	const (
		maxPages = 10
		freeSize = 10
	)
	first := ""
	for page := range maxPages {
		body, err := q.get(ctx, pageURL(size, page), headers)
		if page == 0 && size > freeSize && statusCode(err) == http.StatusBadRequest {
			size = freeSize
			body, err = q.get(ctx, pageURL(size, page), headers)
		}
		if err != nil {
			return err
		}
		var out struct {
			Data *struct {
				Emails []json.RawMessage `json:"emails"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return err
		}
		if out.Data == nil {
			return errors.New("no data in the answer")
		}
		q.emitHostsIn(string(body))
		if len(out.Data.Emails) < size {
			return nil
		}
		// Tomba's free plan answers every page with the first one.
		if top := string(out.Data.Emails[0]); page == 0 {
			first = top
		} else if top == first {
			return errors.New("the service repeats its first page")
		}
	}
	return errMore("pages", maxPages)
}

// fetchHunterHow searches hunter.how, whose API takes its key only in the URL.
func fetchHunterHow(ctx context.Context, q *sourceQuery) error {
	const (
		size     = 1000
		maxPages = 10
	)
	v := url.Values{
		"api-key": {q.key()}, "fields": {"domain"}, "page_size": {fmt.Sprint(size)},
		"query":      {base64.URLEncoding.EncodeToString([]byte(`domain.suffix="` + q.domain + `"`))},
		"start_time": {"1970-01-01"}, "end_time": {time.Now().UTC().Format(time.DateOnly)},
	}
	for page := 1; page <= maxPages; page++ {
		v.Set("page", fmt.Sprint(page))
		var out struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    struct {
				Total int `json:"total"`
				List  []struct {
					Domain string `json:"domain"`
				} `json:"list"`
			} `json:"data"`
		}
		if err := q.getJSON(ctx, "https://api.hunter.how/search?"+v.Encode(), nil, &out); err != nil {
			return err
		}
		if out.Code != http.StatusOK {
			return fmt.Errorf("code %d: %s", out.Code, out.Message)
		}
		for _, r := range out.Data.List {
			q.emit(r.Domain)
		}
		if len(out.Data.List) == 0 || page*size >= out.Data.Total {
			return nil
		}
	}
	return errMore("results", maxPages*size)
}

func fetchJSMon(ctx context.Context, q *sourceQuery) error {
	const maxPages = 200
	read := func(page int) (pages int, err error) {
		var out struct {
			Subdomains []string `json:"subdomains"`
			TotalPages int      `json:"total_pages"`
		}
		err = q.getJSON(ctx, fmt.Sprintf("https://subdomains.jsmon.sh/api/domain/%s?page=%d", q.domain, page),
			map[string]string{"Api-Key": q.key()}, &out)
		if statusCode(err) == http.StatusForbidden {
			return 0, fmt.Errorf("the plan's quota is used up: %w", err)
		}
		if err == nil && out.Subdomains == nil {
			err = errors.New("no subdomain list in the answer")
		}
		for _, h := range out.Subdomains {
			q.emit(h)
		}
		return out.TotalPages, err
	}
	pages, err := read(1)
	if statusCode(err) == http.StatusNotFound {
		return nil
	}
	if err == nil {
		err = eachPage(q, 2, min(pages, maxPages), func(page int) (bool, error) {
			_, err := read(page)
			return false, err
		})
	}
	if err == nil && pages > maxPages {
		err = errMore("pages", maxPages)
	}
	return err
}

// fetchOTILabs takes a key of OTI Labs itself ("oti_...") or one of RapidAPI.
func fetchOTILabs(ctx context.Context, q *sourceQuery) error {
	const rapidHost = "domain-intelligence-api.p.rapidapi.com"
	host, headers := rapidHost, map[string]string{"X-RapidAPI-Key": q.key(), "X-RapidAPI-Host": rapidHost}
	if strings.HasPrefix(q.key(), "oti_") {
		host, headers = "oti-labs.com", map[string]string{"X-OTI-Key": q.key()}
	}
	var out struct {
		Subdomains []string `json:"subdomains"`
		Live       []struct {
			Host string `json:"host"`
		} `json:"live"`
		Count    int      `json:"count"`
		Returned *int     `json:"returned"`
		Sources  []string `json:"sources_used"`
	}
	if err := patient(q, time.Minute).getJSON(ctx, "https://"+host+"/domain/"+q.domain+"/subdomains?wait=1", headers, &out); err != nil {
		return err
	}
	if out.Subdomains == nil {
		return errors.New("no subdomain list in the answer")
	}
	for _, h := range out.Subdomains {
		q.emit(h)
	}
	for _, l := range out.Live {
		q.emit(l.Host)
	}
	if out.Returned != nil && out.Count > *out.Returned {
		return errMore("names", *out.Returned)
	}
	if slices.ContainsFunc(out.Sources, func(s string) bool { return strings.HasSuffix(s, ": enriching") }) {
		return errors.New("some of its own sources had not answered yet; ask again later for the rest")
	}
	return nil
}

func fetchSecurityScorecard(ctx context.Context, q *sourceQuery) error {
	const (
		size     = 50
		maxPages = 200
	)
	headers := map[string]string{"Authorization": "Token " + q.key()}
	first := ""
	for page := range maxPages {
		body, err := postTo(ctx, q, "https://api.securityscorecard.io/parent-domains/"+q.domain+"/domains", headers,
			map[string]int{"page": page, "page_size": size})
		if page == 0 && statusCode(err) == http.StatusNotFound {
			return nil
		}
		if err != nil {
			return err
		}
		var out struct {
			Entries []struct {
				Domain string `json:"domain"`
			} `json:"entries"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return err
		}
		if out.Entries == nil {
			return errors.New("no domain list in the answer")
		}
		for _, e := range out.Entries {
			q.emit(e.Domain)
		}
		if len(out.Entries) < size {
			return nil
		}
		if page > 0 && out.Entries[0].Domain == first {
			return errors.New("the service repeats its first page")
		}
		if page == 0 {
			first = out.Entries[0].Domain
		}
	}
	return errMore("pages", maxPages)
}

// fetchSherlockeye runs one paid search across the providers Sherlockeye asks.
func fetchSherlockeye(ctx context.Context, q *sourceQuery) error {
	const wait = 60 * time.Second
	body, err := postTo(ctx, patient(q, wait+30*time.Second), "https://api.sherlockeye.io/v1/searches/sync",
		map[string]string{"Authorization": "Bearer " + q.key()},
		map[string]any{"type": "domain", "value": q.domain, "timeoutSeconds": int(wait.Seconds())})
	if err != nil {
		return err
	}
	var out struct {
		Success *bool  `json:"success"`
		Message string `json:"message"`
		Data    struct {
			Results []struct {
				Attributes json.RawMessage `json:"attributes"`
			} `json:"results"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return err
	}
	if out.Success != nil && !*out.Success {
		return errors.New(cmp.Or(out.Message, "the search failed"))
	}
	if out.Data.Results == nil {
		return errors.New("no results in the answer")
	}
	for _, r := range out.Data.Results {
		q.emitHostsIn(string(r.Attributes))
	}
	return nil
}

func fetchSubdomainAPI(ctx context.Context, q *sourceQuery) error {
	var out struct {
		Count      int      `json:"count"`
		Total      int      `json:"total"`
		Subdomains []string `json:"subdomains"`
	}
	if err := q.getJSON(ctx, "https://api.subdomain.app/v1/query?domain="+q.domain, nil, &out); err != nil {
		return err
	}
	if out.Subdomains == nil {
		return errors.New("no subdomain list in the answer")
	}
	for _, h := range out.Subdomains {
		q.emit(h)
	}
	if out.Total > out.Count {
		return errMore("names", out.Count)
	}
	return nil
}

// fetchCensys lists the names in certificates. The key is a personal access
// token, or "<token>:<organization id>".
func fetchCensys(ctx context.Context, q *sourceQuery) error {
	const maxPages = 10 // each costs credits
	token, org, _ := q.keyParts()
	headers := map[string]string{"Authorization": "Bearer " + token}
	if org != "" {
		headers["X-Organization-ID"] = org
	}
	in := map[string]any{"query": `cert.names: "` + q.domain + `"`, "fields": []string{"cert.names"}, "page_size": 100}
	for range maxPages {
		body, err := postTo(ctx, q, "https://api.platform.censys.io/v3/global/search/query", headers, in)
		if err != nil {
			return err
		}
		var out struct {
			Result *struct {
				Hits []struct {
					Cert struct {
						Resource struct {
							Names []string `json:"names"`
						} `json:"resource"`
					} `json:"certificate_v1"`
				} `json:"hits"`
				Next string `json:"next_page_token"`
			} `json:"result"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return err
		}
		if out.Result == nil {
			return errors.New("no result in the answer")
		}
		for _, h := range out.Result.Hits {
			for _, n := range h.Cert.Resource.Names {
				q.emit(n)
			}
		}
		if out.Result.Next == "" || out.Result.Next == in["page_token"] {
			return nil
		}
		in["page_token"] = out.Result.Next
	}
	return errMore("pages", maxPages)
}

// fetchNetlas downloads the names in one request of the counted size. Only paid
// plans may take more than 200.
func fetchNetlas(ctx context.Context, q *sourceQuery) error {
	const (
		freeSize = 200
		maxSize  = 10000 // a download is billed by the record
	)
	headers := map[string]string{"X-API-Key": q.key()}
	query := fmt.Sprintf("domain:*.%s AND NOT domain:%s", q.domain, q.domain)
	var total struct {
		Count *int `json:"count"`
	}
	if err := q.getJSON(ctx, "https://app.netlas.io/api/domains_count/?q="+url.QueryEscape(query), headers, &total); err != nil {
		return err
	}
	if total.Count == nil {
		return errors.New("no count in the answer")
	}
	if *total.Count == 0 {
		return nil
	}
	download := func(size int) ([]byte, error) {
		return postTo(ctx, q, "https://app.netlas.io/api/domains/download/", headers,
			map[string]any{"q": query, "fields": []string{"domain"}, "source_type": "include", "size": size})
	}
	size := min(*total.Count, maxSize)
	body, err := download(size)
	if code := statusCode(err); size > freeSize && code >= 400 && code < 500 &&
		code != http.StatusUnauthorized && code != http.StatusTooManyRequests {
		size = freeSize
		body, err = download(size)
	}
	if err != nil {
		return err
	}
	var rows []struct {
		Data struct {
			Domain string `json:"domain"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return err
	}
	for _, r := range rows {
		q.emit(r.Data.Domain)
	}
	if size < *total.Count {
		return fmt.Errorf("read %d of %d names", size, *total.Count)
	}
	return nil
}

// fetchOnyphe searches passive DNS and the scans with their certificates.
func fetchOnyphe(ctx context.Context, q *sourceQuery) error {
	const maxPages = 10 // the API ends at 10,000 results
	read := func(category string, page int) (last int, err error) {
		v := url.Values{"q": {"category:" + category + " domain:" + q.domain}, "page": {fmt.Sprint(page)}, "size": {"1000"}}
		var out struct {
			Error   int               `json:"error"`
			Text    string            `json:"text"`
			Results []json.RawMessage `json:"results"`
			MaxPage json.RawMessage   `json:"max_page"` // a number or a string
		}
		if err := q.getJSON(ctx, "https://www.onyphe.io/api/v2/search/?"+v.Encode(),
			map[string]string{"Authorization": "bearer " + q.key()}, &out); err != nil {
			return 0, err
		}
		if out.Error != 0 {
			return 0, fmt.Errorf("error %d: %s", out.Error, out.Text)
		}
		for _, r := range out.Results {
			q.emitHostsIn(string(r))
		}
		last = 1
		_, _ = fmt.Sscan(strings.Trim(string(out.MaxPage), `"`), &last)
		if len(out.Results) == 0 {
			last = 0
		}
		return last, nil
	}
	search := func(category string) error {
		last, err := read(category, 1)
		if err == nil {
			err = eachPage(q, 2, min(last, maxPages), func(page int) (bool, error) {
				n, err := read(category, page)
				return n == 0, err
			})
		}
		if err == nil && last > maxPages {
			err = errMore("pages", maxPages)
		}
		if err != nil {
			err = fmt.Errorf("%s: %w", category, err)
		}
		return err
	}
	return inParallel(func() error { return search("resolver") }, func() error { return search("datascan") })
}

// fetchScanMalware reads three separate collections: certificate names, hosts
// seen while pages were rendered, and the archive of scans.
func fetchScanMalware(ctx context.Context, q *sourceQuery) error {
	const (
		api       = "https://scanmalware.com/api/v1/"
		size      = 100
		maxPages  = 10
		attempts  = 3
		shedRetry = 5 * time.Second
	)
	names := func(path string) error {
		for attempt := 1; ; attempt++ {
			var out struct {
				Subdomains     []string        `json:"subdomains"`
				Unresolved     []string        `json:"subdomains_unresolved"`
				Nameservers    []string        `json:"nameserver_hosts"`
				Degraded       bool            `json:"degraded"`
				DegradedReason string          `json:"degraded_reason"`
				CTTruncated    bool            `json:"subdomains_truncated"`
				Truncated      map[string]bool `json:"truncated"`
			}
			if err := q.getJSON(ctx, api+path, nil, &out); err != nil {
				return err
			}
			if out.Subdomains == nil {
				return errors.New("no subdomain list in the answer")
			}
			for _, h := range slices.Concat(out.Subdomains, out.Unresolved, out.Nameservers) {
				q.emit(h)
			}
			if out.Degraded {
				if attempt < attempts && sleep(ctx, shedRetry) {
					continue
				}
				return fmt.Errorf("certificate names are incomplete: %s", cmp.Or(out.DegradedReason, "degraded"))
			}
			truncated := out.CTTruncated
			for _, t := range out.Truncated {
				truncated = truncated || t
			}
			if truncated {
				return errMore("names", len(out.Subdomains))
			}
			return nil
		}
	}
	scans := func() error {
		for page := 1; page <= maxPages; page++ {
			v := url.Values{"q": {"domain:*." + q.domain}, "limit": {fmt.Sprint(size)}, "page": {fmt.Sprint(page)}}
			var out struct {
				Results []struct {
					URL      string `json:"url"`
					FinalURL string `json:"final_url"`
				} `json:"results"`
			}
			if err := q.getJSON(ctx, api+"search/smql?"+v.Encode(), nil, &out); err != nil {
				return err
			}
			if out.Results == nil {
				return errors.New("no scan list in the answer")
			}
			for _, r := range out.Results {
				q.emitHostsIn(r.URL + " " + r.FinalURL)
			}
			if len(out.Results) < size {
				return nil
			}
		}
		return errMore("scans", maxPages*size)
	}
	return errors.Join(
		names("ct/dns/"+q.domain+"?subdomain_limit=5000"),
		names("hosts/"+q.domain+"?subdomains_only=true"),
		scans(),
	)
}

// fetchShodan reads the DNS database, then the scanned hosts whose names or
// certificates carry the domain. Each page of either costs a query credit.
func fetchShodan(ctx context.Context, q *sourceQuery) error {
	const (
		maxDNSPages    = 100
		maxSearchPages = 2
	)
	dns := func() error {
		for page := 1; page <= maxDNSPages; page++ {
			v := url.Values{"key": {q.key()}, "page": {fmt.Sprint(page)}}
			body, err := q.get(ctx, "https://api.shodan.io/dns/domain/"+q.domain+"?"+v.Encode(), nil)
			if statusCode(err) == http.StatusNotFound {
				return nil
			}
			if err != nil {
				return err
			}
			var out struct {
				Subdomains []string `json:"subdomains"`
				More       bool     `json:"more"`
				Error      string   `json:"error"`
			}
			if err := json.Unmarshal(body, &out); err != nil {
				return err
			}
			if out.Error != "" {
				return errors.New(out.Error)
			}
			for _, s := range out.Subdomains {
				q.emit(s + "." + q.domain)
			}
			q.emitHostsIn(string(body)) // CNAME, MX and NS values
			if !out.More {
				return nil
			}
		}
		return errMore("pages", maxDNSPages)
	}
	search := func(query string) error {
		seen := 0
		for page := 1; page <= maxSearchPages; page++ {
			v := url.Values{"key": {q.key()}, "query": {query}, "page": {fmt.Sprint(page)}}
			var out struct {
				Matches []json.RawMessage `json:"matches"`
				Total   int               `json:"total"`
				Error   string            `json:"error"`
			}
			if err := q.getJSON(ctx, "https://api.shodan.io/shodan/host/search?"+v.Encode(), nil, &out); err != nil {
				return fmt.Errorf("%s: %w", query, err)
			}
			if out.Error != "" {
				return fmt.Errorf("%s: %s", query, out.Error)
			}
			for _, m := range out.Matches {
				q.emitHostsIn(string(m))
			}
			if seen += len(out.Matches); len(out.Matches) == 0 || seen >= out.Total {
				return nil
			}
		}
		return fmt.Errorf("%s: %w", query, errMore("results", seen))
	}
	searches := func() error {
		return inParallel(func() error { return search("hostname:" + q.domain) }, func() error { return search("ssl:" + q.domain) })
	}
	if err := dns(); err != nil {
		if code := statusCode(err); code == http.StatusUnauthorized || code == http.StatusTooManyRequests {
			return err
		}
		return errors.Join(err, searches())
	}
	return searches()
}

// fetchWhoisXML uses the v2 API: v1 ends at 10,000 names.
func fetchWhoisXML(ctx context.Context, q *sourceQuery) error {
	const maxPages = 50
	v := url.Values{"apiKey": {q.key()}, "domainName": {q.domain}} // the API takes no header
	for range maxPages {
		var out struct {
			Result *struct {
				Records []struct {
					Domain string `json:"domain"`
				} `json:"records"`
				Next string `json:"nextPageSearchAfter"`
			} `json:"result"`
		}
		if err := q.getJSON(ctx, "https://subdomains.whoisxmlapi.com/api/v2?"+v.Encode(), nil, &out); err != nil {
			return err
		}
		if out.Result == nil {
			return errors.New("no result in the answer")
		}
		for _, r := range out.Result.Records {
			q.emit(r.Domain)
		}
		if out.Result.Next == "" || out.Result.Next == v.Get("searchAfter") {
			return nil
		}
		v.Set("searchAfter", out.Result.Next)
	}
	return errMore("pages", maxPages)
}

// fetchZoomEye takes "<zoomeye.ai or zoomeye.org>:<key>" as its key.
func fetchZoomEye(ctx context.Context, q *sourceQuery) error {
	const (
		size     = 1000
		maxPages = 50
	)
	host, key, ok := q.keyParts()
	if !ok {
		return errors.New("the key must be <host>:<key>, such as zoomeye.ai:<key>")
	}
	query := base64.StdEncoding.EncodeToString([]byte(`domain="` + q.domain + `"`))
	read := func(page int) (n, total int, err error) {
		body, err := postTo(ctx, q, "https://api."+host+"/v2/search", map[string]string{"API-KEY": key}, map[string]any{
			"qbase64": query, "sub_type": "all", "page": page, "pagesize": size, "fields": "domain,hostname,rdns,url,ssl",
		})
		if err != nil {
			return 0, 0, err
		}
		var out struct {
			Code    int               `json:"code"`
			Message string            `json:"message"`
			Total   int               `json:"total"`
			Data    []json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return 0, 0, err
		}
		if out.Code != 60000 {
			return 0, 0, fmt.Errorf("code %d: %s", out.Code, out.Message)
		}
		for _, r := range out.Data {
			q.emitHostsIn(string(r))
		}
		return len(out.Data), out.Total, nil
	}
	n, total, err := read(1)
	if err != nil || n == 0 {
		return err
	}
	pages := (total + size - 1) / size
	var ended atomic.Bool
	err = eachPage(q, 2, min(pages, maxPages), func(page int) (bool, error) {
		n, _, err := read(page)
		if n == 0 {
			ended.Store(true)
		}
		return n == 0, err
	})
	if err == nil && !ended.Load() && pages > maxPages {
		err = errMore("results", maxPages*size)
	}
	return err
}
