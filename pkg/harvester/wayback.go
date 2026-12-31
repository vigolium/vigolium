package harvester

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sourcegraph/conc"
	"github.com/sourcegraph/conc/pool"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"go.uber.org/zap"
)

const (
	waybackBaseURL    = "https://web.archive.org"
	waybackTimeout    = 60 * time.Second
	waybackMaxRetries = 3
	waybackRetryDelay = 1 * time.Second
	waybackMaxBackoff = 4 * time.Second
)

// waybackAPIError represents an error from the Wayback Machine CDX API.
type waybackAPIError struct {
	StatusCode int
	Status     string
	URL        string
}

func (e *waybackAPIError) Error() string {
	return fmt.Sprintf("wayback API error: %s for %s", e.Status, e.URL)
}

// waybackClient fetches URLs from the Wayback Machine CDX API.
type waybackClient struct {
	httpClient *http.Client
	baseURL    string
	userAgent  string
	maxRetries int
	retryDelay time.Duration
	maxBackoff time.Duration

	// pageSize and maxRows bound the paged index query; zero means the
	// package default (see cdxBounds).
	pageSize int
	maxRows  int
	// exhaustive with no row cap also lists what the filters below leave out.
	exhaustive bool
	filter     CaptureFilter

	// queries and replays pace an exhaustive harvest, and mining bounds its
	// replays in flight. A scan's few targets go without.
	queries, replays *pacer
	mining           slots
}

// The Internet Archive refuses more than 30 index queries or 600 replays a
// minute, and asks clients to stay at 80% of that:
// https://github.com/edgi-govdata-archiving/wayback/blob/main/src/wayback/_client.py
const (
	cdxPerMinute     = 24
	replaysPerSecond = 8
	replaysInFlight  = 10
)

// errCDXRead is an index page cut off while it was read.
var errCDXRead = errors.New("read response")

func newWaybackClient(proxyURL ...string) *waybackClient {
	var proxy string
	if len(proxyURL) > 0 {
		proxy = proxyURL[0]
	}
	return &waybackClient{
		httpClient: newStreamClient(waybackTimeout, proxy),
		baseURL:    waybackBaseURL,
		userAgent:  httpmsg.DefaultUserAgent(),
		maxRetries: waybackMaxRetries,
		retryDelay: waybackRetryDelay,
		maxBackoff: waybackMaxBackoff,
	}
}

// fetch retrieves historical URLs for the given domain from Wayback Machine.
// It streams results line-by-line and sends each URL string to the results channel.
//
// The index query is only the first half. What a CDX index holds is the URLs a
// crawler happened to record; what it cannot hold is an endpoint that was only
// ever named inside a JavaScript bundle, or a path a site owner listed in
// robots.txt precisely so no crawler would follow it. Both are recoverable,
// because the archive also serves the captured bodies — see mine.
func (c *waybackClient) fetch(ctx context.Context, domain string, results chan<- Result, sourceName string) error {
	_, mine, err := c.fetchGroup(ctx, group{domain: domain}, results, sourceName)
	if mine != nil {
		mine()
	}
	return err
}

// fetchGroup reads the index for g and returns the mining that is left to do;
// see wildcardSource.
func (c *waybackClient) fetchGroup(ctx context.Context, g group, results chan<- Result, sourceName string) (uncovered []string, mine func(), err error) {
	if g.domain == "" {
		return nil, nil, errors.New("domain cannot be empty")
	}
	m := &waybackMiner{c: c, e: emitter{ctx: ctx, ch: results, source: sourceName}, domain: g.domain,
		sel: selectFor(g, mineMaxBodies), robots: map[string]bool{}, slots: c.mining, sent: map[capture]bool{}}
	if m.slots == nil {
		m.slots = make(slots, mineConcurrency)
	}
	complete, err := c.fetchIndex(ctx, g.domain, results, sourceName, m.add)
	if ctx.Err() != nil {
		m.early.Wait()
		return nil, nil, ctx.Err()
	}
	for _, d := range g.below {
		if !m.passed(d) && (!complete || m.reached != "") {
			uncovered = append(uncovered, d)
		}
	}
	// URLs written in a body have no date, status or type to filter by.
	if c.filter.Active() {
		return uncovered, nil, err
	}
	// A later index page failing still leaves the rows earlier pages
	// produced worth mining.
	m.sel.drop(uncovered)
	return uncovered, m.mine, err
}

// cdxMimeExclusion drops index rows whose content cannot carry an endpoint.
// statuscode is filtered to "not 404" only: 301/302/401/403 rows are real
// endpoints, and the mining pass reads the status itself.
const (
	cdxStatusFilter  = "!statuscode:404"
	cdxMimeExclusion = "!mimetype:(image|font|video|audio)/.*"

	// cdxMaxEmptyPages stops paging when the server keeps handing out resume
	// keys for pages with no rows (every row in the block filtered or
	// collapsed away) — progress that never arrives is a loop.
	cdxMaxEmptyPages = 3
)

// cdxBounds resolves the page size and row cap; a zero field (a client built
// without setCDXBounds) means the package default, and a resolved row cap of 0
// means unbounded.
func (c *waybackClient) cdxBounds() (pageSize, maxRows int) {
	pageSize, maxRows = c.pageSize, c.maxRows
	if pageSize <= 0 {
		pageSize = DefaultCDXPageSize
	}
	if maxRows == 0 {
		maxRows = DefaultCDXMaxRows
	}
	if maxRows < 0 {
		maxRows = 0
	}
	return pageSize, maxRows
}

// indexURL renders one page of the domain index query. collapse=urlkey keeps
// one row per URL; the filters are applied server side so excluded rows never
// cross the wire. resumeKey is passed verbatim: the server prints it already
// URL-encoded and expects it back exactly as printed.
func (c *waybackClient) indexURL(domain string, pageSize int, resumeKey string, paged bool) string {
	// timestamp, mimetype and statuscode ride along with the URL the index
	// already returned: they cost nothing extra on the wire and they are what
	// lets the mining pass replay a capture and skip the ones with no body.
	apiURL := fmt.Sprintf("%s/cdx/search/cdx?url=*.%s/*&output=txt&fl=original,timestamp,mimetype,statuscode&collapse=urlkey", c.baseURL, domain)
	if !c.exhaustive || c.maxRows >= 0 {
		// What the caller says about statuses or types replaces the default.
		if len(c.filter.MatchStatus)+len(c.filter.DropStatus) == 0 {
			apiURL += "&filter=" + url.QueryEscape(cdxStatusFilter)
		}
		if len(c.filter.MatchMIME)+len(c.filter.DropMIME) == 0 {
			apiURL += "&filter=" + url.QueryEscape(cdxMimeExclusion)
		}
	}
	apiURL += c.filter.query(waybackCDX)
	if !paged {
		return apiURL
	}
	apiURL += fmt.Sprintf("&showResumeKey=true&limit=%d", pageSize)
	if resumeKey != "" {
		apiURL += "&resumeKey=" + resumeKey
	}
	return apiURL
}

// fetchIndex streams the CDX index page by page, emitting every URL it reports
// and handing the row to keep so the mining pass can choose what to read.
// complete is false when the archive may hold more.
//
// Paging follows the CDX resumption protocol: each page asks for
// showResumeKey=true&limit=<page_size>, and the server ends a page that has
// more behind it with a blank line and the key to resume from. Paging stops
// when no key comes back, at the max_rows cap (reported as a LimitCDXMaxRows
// Result), or on a repeated key / run of empty pages.
//
// Fallback: a server that ignores showResumeKey returns a full first page and
// no key. That looks exactly like "done", so a first page that came back full
// without a key is re-read once unpaged — the pre-paging query — skipping the
// rows already emitted, bounded by the same row cap.
func (c *waybackClient) fetchIndex(ctx context.Context, domain string, results chan<- Result, sourceName string, keep func(cdxRow)) (complete bool, err error) {
	pageSize, maxRows := c.cdxBounds()

	var (
		total      int
		capHit     bool
		gaveUp     bool // stopped without knowing that nothing follows
		resumeKey  string
		emptyPages int
		firstPage  map[string]struct{} // URLs of page 1, for the unpaged fallback
	)

	// emit forwards one row, returning false when the caller must stop: the
	// row cap is reached (the refused row proves there was more) or ctx ended.
	emit := func(row cdxRow) (bool, error) {
		if maxRows > 0 && total >= maxRows {
			capHit = true
			return false, nil
		}
		total++
		keep(row)
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case results <- Result{Source: sourceName, URL: row.URL}:
		}
		return true, nil
	}

	for page := 1; ; page++ {
		apiURL := c.indexURL(domain, pageSize, resumeKey, true)
		if page == 1 {
			firstPage = make(map[string]struct{})
		}
		readPage := func() (string, int, error) {
			return c.readIndexPage(ctx, apiURL, func(row cdxRow) (bool, error) {
				if page == 1 {
					firstPage[row.URL] = struct{}{}
				}
				return emit(row)
			})
		}
		totalBefore := total
		next, n, err := readPage()
		for try := 0; try < c.maxRetries && errors.Is(err, errCDXRead) && ctx.Err() == nil; try++ {
			// Its rows are sent again; the harvester drops duplicates.
			total = totalBefore
			next, n, err = readPage()
		}
		if err != nil {
			if page == 1 || ctx.Err() != nil {
				return false, err
			}
			// Later pages failing keeps what earlier pages produced: the
			// error still reaches the harvester, and mining still runs.
			return false, fmt.Errorf("cdx page %d: %w", page, err)
		}
		if capHit || ctx.Err() != nil {
			break
		}

		if next == "" {
			if page == 1 && n >= pageSize {
				gaveUp = true
				zap.L().Debug("Wayback: full first page without a resume key; re-reading unpaged",
					zap.String("domain", domain), zap.Int("page_size", pageSize))
				_, _, err := c.readIndexPage(ctx, c.indexURL(domain, 0, "", false), func(row cdxRow) (bool, error) {
					if _, done := firstPage[row.URL]; done {
						return true, nil
					}
					return emit(row)
				})
				if err != nil && (ctx.Err() != nil || total == 0) {
					return false, err
				}
				if err != nil {
					return false, fmt.Errorf("cdx unpaged fallback: %w", err)
				}
			}
			break
		}

		if maxRows > 0 && total >= maxRows {
			capHit = true
			break
		}
		if next == resumeKey {
			gaveUp = true
			zap.L().Debug("Wayback: resume key repeated; stopping", zap.String("domain", domain))
			break
		}
		if n == 0 {
			emptyPages++
			if emptyPages >= cdxMaxEmptyPages {
				gaveUp = true
				zap.L().Debug("Wayback: consecutive empty pages; stopping", zap.String("domain", domain))
				break
			}
		} else {
			emptyPages = 0
		}
		resumeKey = next
		firstPage = nil
	}

	if capHit {
		zap.L().Warn("Wayback: CDX index stopped at max_rows; the harvest for this domain is incomplete",
			zap.String("domain", domain), zap.Int("max_rows", maxRows))
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case results <- Result{Source: sourceName, Limit: LimitCDXMaxRows}:
		}
	}
	return !capHit && !gaveUp, ctx.Err()
}

// readIndexPage fetches one index page and hands each row to emit, returning
// the page's resume key ("" when the server sent none) and how many rows it
// delivered. emit returning false stops the read early.
//
// With showResumeKey=true the key is the last line, after a blank line. A
// line is only taken as the key when it follows a blank line, holds no
// whitespace or "://", and nothing but blank lines follows it; otherwise it is
// emitted as an ordinary row (an older server answering with bare URLs).
func (c *waybackClient) readIndexPage(ctx context.Context, apiURL string, emit func(cdxRow) (bool, error)) (string, int, error) {
	resp, err := c.fetchWithRetry(ctx, apiURL, true)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	var (
		n        int
		sawBlank bool
		pending  string // candidate resume key, not yet known to be last
	)
	handle := func(line string) (bool, error) {
		row := parseCDXLine(line)
		if row.URL == "" {
			return true, nil
		}
		n++
		return emit(row)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return "", n, err
		}

		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			sawBlank = true
			continue
		}
		if pending != "" {
			// More content after the candidate: it was a row after all.
			cont, err := handle(pending)
			pending = ""
			if err != nil || !cont {
				return "", n, err
			}
		}
		if sawBlank && !strings.ContainsAny(line, " \t") && !strings.Contains(line, "://") {
			pending = line
			sawBlank = false
			continue
		}
		sawBlank = false

		cont, err := handle(line)
		if err != nil || !cont {
			return "", n, err
		}
	}

	if err := scanner.Err(); err != nil {
		return "", n, fmt.Errorf("%w: %w", errCDXRead, err)
	}
	return pending, n, nil
}

// parseCDXLine splits a plain-text CDX row of
// `original timestamp mimetype statuscode`. Trailing fields may be absent, and a
// row that is nothing but a URL still parses — the field list is a request, not
// a guarantee, and older deployments answer with the URL alone.
//
// Splitting on whitespace is safe because the CDX index stores `original`
// percent-encoded, so a captured URL never contains a literal space.
func parseCDXLine(line string) cdxRow {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return cdxRow{}
	}

	row := cdxRow{URL: fields[0]}
	if len(fields) > 1 {
		row.Timestamp = fields[1]
	}
	if len(fields) > 2 {
		row.MIME = fields[2]
	}
	if len(fields) > 3 {
		row.Status = fields[3]
	}
	return row
}

// replayURL renders the raw-capture replay address for one row. The `id_`
// modifier is what makes this usable: without it the archive rewrites every link
// in the body to point back at itself, which would turn mining into a list of
// web.archive.org URLs.
func (c *waybackClient) replayURL(timestamp, target string) string {
	return fmt.Sprintf("%s/web/%sid_/%s", c.baseURL, timestamp, target)
}

// waybackMiner reads a bounded selection of the archived bodies of a group and
// emits the endpoints found inside them.
type waybackMiner struct {
	c      *waybackClient
	e      emitter
	domain string // the group's; what it covers is emitted
	sel    *selections
	slots  slots

	// robots has the hosts with a robots.txt in the index.
	robots map[string]bool
	// host is that of the last row, and reached the furthest indexOrder of any.
	host, reached string
	// early reads the bodies that are sure to be selected while the index is still
	// being read; sent are those.
	early conc.WaitGroup
	sent  map[capture]bool
}

// add takes one index row.
func (m *waybackMiner) add(row cdxRow) {
	if host := rowHost(row.URL); host != m.host {
		m.host = host
		m.reached = max(m.reached, indexOrder(host))
	}
	if m.c.filter.Active() {
		return
	}
	if isRobotsURL(row.URL) {
		if u, err := url.Parse(row.URL); err == nil {
			m.robots[archiveHost(u.Hostname())] = true
		}
	}
	t := m.sel.add(row)
	// A scan waits: its caps keep what comes first, and that is to be the index.
	if !m.c.exhaustive || len(t.domains) == 0 || row.Timestamp == "" || m.sent[row.capture()] {
		return
	}
	m.sent[row.capture()] = true
	m.early.Go(func() { mineExtracted([]mineTarget{t}, m.body, m.e) })
}

func (m *waybackMiner) body(row cdxRow) []byte { return m.read(row.capture()) }

func (m *waybackMiner) read(snap capture) []byte {
	return m.slots.do(m.e.ctx, func() []byte {
		if m.c.replays.wait(m.e.ctx, false) != nil {
			return nil
		}
		return m.c.mineBody(m.e.ctx, snap)
	})
}

// mine does what add has not. It is skipped entirely when no row carries a
// timestamp: a replay is addressed by timestamp, so without one there is nothing
// to fetch and the index response was not the one this code asked for.
func (m *waybackMiner) mine() {
	defer m.early.Wait()
	if !slices.ContainsFunc(m.sel.list, func(s *selection) bool { return s.dated }) {
		return
	}

	// Sitemaps are read by their own parser, so what may be one waits until those
	// robots.txt names are known.
	var first, later []mineTarget
	for _, t := range m.sel.targets(m.sent) {
		switch {
		case isRobotsURL(t.URL):
		case strings.Contains(strings.ToLower(t.URL+t.MIME), "xml"), isSitemapURL(t.URL):
			later = append(later, t)
		default:
			first = append(first, t)
		}
	}
	m.early.Go(func() { mineExtracted(first, m.body, m.e) })

	read := m.mineSitemaps(m.mineRobots())
	later = slices.DeleteFunc(later, func(t mineTarget) bool { return read[t.URL] })
	mineExtracted(later, m.body, m.e)
}

// passed reports whether the index went on to a later host, and so named all it
// has of this one. Its end proves nothing: the server also ends an answer, without
// a resume key, after a number of captures that left too few rows for a page.
func (m *waybackMiner) passed(host string) bool { return indexOrder(host) < m.reached }

// indexOrder is host as the index sorts it: "com,example,www)" without the "www".
func indexOrder(host string) string {
	labels := strings.Split(archiveHost(host), ".")
	slices.Reverse(labels)
	return strings.Join(labels, ",") + ")"
}

// archiveHost is host as the archive files it: without a leading "www.", so both
// have one history.
func archiveHost(host string) string {
	host = cleanHost(host)
	if first, rest, ok := strings.Cut(host, "."); ok && strings.HasPrefix(first, "www") && strings.Trim(first[3:], "0123456789") == "" {
		return rest
	}
	return host
}

// mineRobots walks each host's robots.txt history and emits the paths it
// disallowed, returning the sitemaps those files pointed at.
//
// The history is the point. A single current robots.txt is a small file; ten
// years of versions name every admin console, staging path and export endpoint
// the site ever asked crawlers to leave alone.
func (m *waybackMiner) mineRobots() []capture {
	var hosts []string
	asked := map[string]bool{}
	for _, s := range m.sel.list {
		for _, host := range s.hosts {
			key := archiveHost(host)
			// An index that went past the host without the file has no history of it.
			if s.dated && !asked[key] && (m.robots[key] || !m.passed(host)) {
				asked[key] = true
				hosts = append(hosts, host)
			}
		}
	}

	found := pool.NewWithResults[[]capture]()
	for _, host := range hosts {
		found.Go(func() []capture {
			snaps := pool.NewWithResults[[]capture]()
			for _, snap := range m.c.robotsSnapshots(m.e.ctx, host) {
				snaps.Go(func() []capture { return m.robotsFile(snap) })
			}
			return slices.Concat(snaps.Wait()...)
		})
	}
	return slices.Concat(found.Wait()...)
}

func (m *waybackMiner) robotsFile(snap capture) []capture {
	body := m.read(snap)
	if len(body) == 0 {
		return nil
	}
	base, err := url.Parse(snap.URL)
	if err != nil {
		return nil
	}

	paths, sitemaps := parseRobots(body, base)
	for _, path := range paths {
		if minedURLInScope(path, m.domain) {
			m.e.send(path)
		}
	}

	refs := make([]capture, 0, len(sitemaps))
	for _, sitemap := range sitemaps {
		refs = append(refs, capture{URL: sitemap, Timestamp: snap.Timestamp})
	}
	return refs
}

// robotsSnapshots asks the index for the distinct versions of one host's
// robots.txt. collapse=digest is what makes this cheap and worth doing: it
// returns one row per *content* change rather than one per capture, so a file
// fetched daily for a decade comes back as the handful of times it was edited.
func (c *waybackClient) robotsSnapshots(ctx context.Context, host string) []capture {
	target := host + "/robots.txt"
	apiURL := fmt.Sprintf("%s/cdx/search/cdx?url=%s&output=txt&fl=original,timestamp&collapse=digest&filter=statuscode:200&limit=%d",
		c.baseURL, url.QueryEscape(target), mineMaxRobotsSnaps)

	resp, err := c.fetchWithRetry(ctx, apiURL, false)
	if err != nil {
		zap.L().Debug("Wayback: robots history unavailable", zap.String("host", host), zap.Error(err))
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	var snapshots []capture
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() && len(snapshots) < mineMaxRobotsSnaps {
		row := parseCDXLine(scanner.Text())
		if row.URL == "" || row.Timestamp == "" {
			continue
		}
		snapshots = append(snapshots, row.capture())
	}
	return snapshots
}

// mineSitemaps follows sitemap documents and emits the URLs they list, returning
// the set it read. A sitemap index points at further sitemaps, so exactly one
// level of nesting is followed before the budget stops it.
func (m *waybackMiner) mineSitemaps(refs []capture) map[string]bool {
	read := make(map[string]bool)
	budget := mineMaxSitemaps * len(m.sel.list)

	// pass reads every reference it can still afford and returns the nested
	// sitemaps they named. It runs sequentially at the top level and once more
	// for the nested set, which is the whole of the "one level down" rule.
	pass := func(refs []capture) []capture {
		p := pool.NewWithResults[[]capture]()
		for _, ref := range refs {
			if len(read) >= budget {
				break
			}
			if read[ref.URL] {
				continue
			}
			read[ref.URL] = true

			p.Go(func() []capture {
				body := m.read(ref)
				if len(body) == 0 {
					return nil
				}
				base, err := url.Parse(ref.URL)
				if err != nil {
					return nil
				}

				var nested []capture
				for _, entry := range parseSitemap(body, base, m.domain) {
					if isSitemapURL(entry) {
						nested = append(nested, capture{URL: entry, Timestamp: ref.Timestamp})
						continue
					}
					m.e.send(entry)
				}
				return nested
			})
		}
		return slices.Concat(p.Wait()...)
	}

	pass(pass(refs))
	return read
}

// mineBody fetches one archived capture, capped at mineMaxBodyBytes. A failure
// is a debug line rather than an error: mining is additive, and losing one
// capture should not cost the index results already emitted.
func (c *waybackClient) mineBody(ctx context.Context, snap capture) []byte {
	if snap.Timestamp == "" || snap.URL == "" {
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.replayURL(snap.Timestamp, snap.URL), nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		zap.L().Debug("Wayback: replay failed", zap.String("url", snap.URL), zap.Error(err))
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil
	}
	return readCappedBody(resp)
}

// fetchWithRetry sends one index query. Those that are not urgent wait until no
// other is waiting.
func (c *waybackClient) fetchWithRetry(ctx context.Context, apiURL string, urgent bool) (*http.Response, error) {
	var lastErr error

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			delay := c.retryDelay * time.Duration(1<<(attempt-1))
			if delay > c.maxBackoff {
				delay = c.maxBackoff
			}

			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}

		if err := c.queries.wait(ctx, urgent); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
		if err != nil {
			return nil, fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("User-Agent", c.userAgent)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}

		if resp.StatusCode == http.StatusOK {
			return resp, nil
		}

		_ = resp.Body.Close()

		// A 403 is the archive refusing the domain or the caller; asking again
		// does not change it.
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
			lastErr = &waybackAPIError{
				StatusCode: resp.StatusCode,
				Status:     resp.Status,
				URL:        apiURL,
			}
			if d, ok := httpmsg.ParseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok && c.exhaustive {
				if d > retryMaxWait {
					return nil, lastErr
				}
				c.queries.pause(d)
			}
			continue
		}

		return nil, &waybackAPIError{
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			URL:        apiURL,
		}
	}

	if lastErr != nil {
		return nil, fmt.Errorf("max retries exceeded: %w", lastErr)
	}

	return nil, errors.New("max retries exceeded")
}

// WaybackSource collects URLs from the Wayback Machine CDX API.
type WaybackSource struct {
	client *waybackClient
}

// NewWaybackSource creates a new Wayback Machine harvester source.
// proxyURL is optional; pass "" for no proxy.
func NewWaybackSource(proxyURL ...string) *WaybackSource {
	return &WaybackSource{
		client: newWaybackClient(proxyURL...),
	}
}

// setCDXBounds applies the harvest's CDX page size and row cap (cdxTunable).
func (s *WaybackSource) setCDXBounds(pageSize, maxRows int) {
	s.client.pageSize, s.client.maxRows = pageSize, maxRows
	if maxRows == 0 {
		// The harvester resolves "unbounded" to 0; the client reads 0 as
		// "default", so carry unbounded as a negative value.
		s.client.maxRows = -1
	}
}

func (s *WaybackSource) setExhaustive(on bool) {
	c := s.client
	c.exhaustive, c.queries, c.replays, c.mining = on, nil, nil, nil
	if on {
		// The two seconds are for requests that arrive closer together than they left.
		c.queries = &pacer{n: cdxPerMinute, period: time.Minute + 2*time.Second}
		c.replays = &pacer{n: replaysPerSecond, period: time.Second}
		c.mining = make(slots, replaysInFlight)
	}
}
func (s *WaybackSource) setFilter(f CaptureFilter) { s.client.filter = f }

func (s *WaybackSource) Name() string   { return "wayback" }
func (s *WaybackSource) NeedsKey() bool { return false }

// Run fetches historical URLs for the domain from Wayback Machine.
func (s *WaybackSource) Run(ctx context.Context, domain string) <-chan Result {
	return runGroup(ctx, s, domain)
}

func (s *WaybackSource) index(ctx context.Context, g group, results chan<- Result) ([]string, func()) {
	uncovered, mine, err := s.client.fetchGroup(ctx, g, results, s.Name())
	if err != nil {
		emit(ctx, results, Result{Source: s.Name(), Error: err})
	}
	return uncovered, mine
}
