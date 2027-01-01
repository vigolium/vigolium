package harvester

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/sourcegraph/conc"
	"github.com/vigolium/vigolium/pkg/utils"
)

// Mining budgets.
//
// Every CDX-style source answers with URLs some crawler already recorded, which
// means an endpoint that was never linked from a captured page — or that only
// ever appeared inside a JavaScript bundle — is invisible to all of them. Mining
// reads the archived *bodies* and pulls the endpoints back out.
//
// The phase is on by default, so the cost is bounded by constants rather than by
// flags: the caps below hold one domain's mining to a few dozen extra requests
// on top of the index query it already paid for.
const (
	// mineMaxBodies caps archived responses fetched per domain per source.
	mineMaxBodies = 25
	// mineMaxRobotsHosts caps how many hosts get a robots.txt history lookup.
	mineMaxRobotsHosts = 3
	// mineMaxRobotsSnaps caps distinct robots.txt versions fetched per host.
	// Old versions are the point: a Disallow line naming an admin path survives
	// in the archive long after the path stopped being linked anywhere.
	mineMaxRobotsSnaps = 6
	// mineMaxSitemaps caps sitemap documents fetched per domain.
	mineMaxSitemaps = 8
	// mineMaxBodyBytes caps a single archived body read. Bundles run large and
	// the tail of a huge one is not worth the transfer inside a phase timeout.
	mineMaxBodyBytes = 2 << 20
	// mineMaxLinksPerBody caps what one body may contribute, so a sitemap-like
	// page cannot crowd out every other mining candidate.
	mineMaxLinksPerBody = 500
	// mineConcurrency caps mining requests in flight against one archive.
	mineConcurrency = 5
	// mineMaxRows caps the mineable index rows retained for candidate selection.
	// Rows are filtered on the way in, so this bounds the *interesting* ones; a
	// selection made from thousands of candidates is no worse than one made from
	// a hundred thousand, and the difference is megabytes held for the length of
	// a network-bound phase.
	mineMaxRows = 5000
)

// cdxRow is one index row, kept only long enough to choose mining candidates.
type cdxRow struct {
	URL       string `json:"url"`
	Timestamp string `json:"-"`
	MIME      string `json:"mime"`
	Status    string `json:"status"`

	// Filename, Offset and Length locate the record inside a WARC file. Only
	// Common Crawl reports them; the Wayback CDX replays by timestamp instead.
	Filename string `json:"filename"`
	Offset   string `json:"offset"`
	Length   string `json:"length"`
}

// capture identifies one archived snapshot: what was captured, and when. It is
// all the mining fetchers need out of an index row, and it is also the shape a
// sitemap reference takes — a sitemap named by a 2016 robots.txt is a 2016
// document, so it carries the date of the file that named it.
type capture struct {
	URL       string
	Timestamp string
}

func (row cdxRow) capture() capture {
	return capture{URL: row.URL, Timestamp: row.Timestamp}
}

// junkExtensions are static assets that add transfer and scan volume without
// adding attack surface.
//
// This is deliberately not `utils.IsMediaURL` or the discovery engine's asset
// lists: those exclude `js` and `css`, and a JavaScript bundle (and its source
// map) is the single highest-yield target there is. The table is applied to
// mined URLs and, through normalizeURL, to every harvested URL before dedup.
var junkExtensions = map[string]bool{
	"css": true, "jpg": true, "jpeg": true, "png": true, "gif": true, "svg": true,
	"webp": true, "bmp": true, "ico": true, "tif": true, "tiff": true, "avif": true,
	"woff": true, "woff2": true, "ttf": true, "otf": true, "eot": true,
	"mp3": true, "mp4": true, "m4a": true, "wav": true, "avi": true, "flv": true,
	"mov": true, "webm": true, "ogv": true, "wmv": true, "ogg": true, "pdf": true,
}

// archiveHosts are the archives' own hostnames. A replayed page routinely
// references them, and following those back into the scan would target the
// archive rather than the domain under test.
var archiveHosts = map[string]bool{
	"web.archive.org":           true,
	"archive.org":               true,
	"data.commoncrawl.org":      true,
	"index.commoncrawl.org":     true,
	"commoncrawl.org":           true,
	"arquivo.pt":                true,
	"contentdelivery.pt":        true,
	"analytics.archive.org":     true,
	"athena.archive.org":        true,
	"web.archive.org.uk":        true,
	"timetravel.mementoweb.org": true,
}

// emitter carries the three values every mining pass needs to report a URL, so
// they are not threaded through each function as separate parameters.
type emitter struct {
	ctx    context.Context
	ch     chan<- Result
	source string
}

// send reports one mined URL, unless the context has already been cancelled.
func (e emitter) send(rawURL string) {
	emit(e.ctx, e.ch, Result{Source: e.source, URL: rawURL, Mined: true})
}

// emit sends one result unless the context has already been cancelled.
func emit(ctx context.Context, results chan<- Result, result Result) {
	select {
	case <-ctx.Done():
	case results <- result:
	}
}

// mineTarget is an archived body and the domains it was selected for.
type mineTarget struct {
	cdxRow
	domains []string
}

// mineExtracted reads archived bodies through the caller's fetcher, all at once
// (the fetcher bounds that), and emits the in-scope URLs written inside them.
//
// Wayback and Common Crawl differ only in how a body is retrieved — a replay by
// timestamp versus a ranged read of a WARC record — so that difference is the
// fetch parameter and everything around it is shared.
func mineExtracted(targets []mineTarget, fetch func(cdxRow) []byte, e emitter) {
	var wg conc.WaitGroup
	for _, t := range targets {
		wg.Go(func() {
			body := fetch(t.cdxRow)
			if len(body) == 0 {
				return
			}
			base, err := url.Parse(t.URL)
			if err != nil {
				return
			}
			// All are above the same host, so the shortest covers the others.
			slices.SortFunc(t.domains, func(a, b string) int { return len(a) - len(b) })
			for _, domain := range t.domains {
				links := extractLinks(body, base, domain)
				for _, link := range links {
					e.send(link)
				}
				if len(links) < mineMaxLinksPerBody {
					break // the domains below have nothing that was not sent
				}
			}
		})
	}
	wg.Wait()
}

// slots bounds the mining requests in flight.
type slots chan struct{}

// or is s, or n slots for one domain when the harvest shares none.
func (s slots) or(n int) slots {
	if s == nil {
		return make(slots, n)
	}
	return s
}

func (s slots) do(ctx context.Context, fetch func() []byte) []byte {
	select {
	case <-ctx.Done():
		return nil
	case s <- struct{}{}:
	}
	defer func() { <-s }()
	return fetch()
}

// absoluteURLPattern matches an absolute http(s) URL inside markup or script.
// The excluded run of characters is what terminates a URL in the surrounding
// syntax — quotes, angle brackets, whitespace, and the bracket family that
// wraps URLs in CSS and template literals.
var absoluteURLPattern = regexp.MustCompile(`https?://[^\s"'<>\\^{}|` + "`" + `\[\]()]+`)

// relativeURLPattern matches a root-relative path inside a string literal. The
// quote is required: an unanchored `/...` match would take every division
// operator in a JavaScript bundle.
//
// An opening parenthesis is deliberately NOT accepted as a delimiter. In
// JavaScript, `(` followed by `/` is a regular-expression literal far more often
// than a URL, and one framework bundle contributes dozens of them — Angular
// alone yields `/&/gi`, `/=/gi`, `/@/gi`, `/,/gi` and friends from its
// `.replace(/x/gi, …)` calls, each of which resolves to a plausible-looking
// endpoint that does not exist.
var relativeURLPattern = regexp.MustCompile(`["'` + "`" + `]\s*(//?[a-zA-Z0-9._~%!$&*+,;=:@/?#\-]{1,400})`)

// jsRegexLiteralPattern matches a regular-expression literal with flags, which
// survives the quote requirement whenever one is stored as a string. `/e/i` is
// not a two-segment path.
var jsRegexLiteralPattern = regexp.MustCompile(`^/[^/\s]{0,40}/[gimsuyd]{1,7}$`)

// locPattern matches a sitemap <loc> entry.
var locPattern = regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`)

// extractLinks pulls in-scope URLs out of one archived body.
//
// Both absolute and root-relative forms are taken: a bundle written for a single
// origin refers to its own API entirely in relative form, and those paths are the
// endpoints worth having.
func extractLinks(body []byte, base *url.URL, domain string) []string {
	if len(body) == 0 {
		return nil
	}

	var (
		out  []string
		seen = make(map[string]bool)
	)

	// keep reports whether extraction should continue. Rendering the URL back to
	// a string is deferred until after the scope check, because most of what a
	// page references — analytics, fonts, CDNs — is out of scope and would pay
	// for a string it never uses.
	keep := func(raw string) bool {
		if len(out) >= mineMaxLinksPerBody {
			return false
		}
		parsed := resolveMinedURL(raw, base)
		if parsed == nil || !hostInScope(parsed.Hostname(), domain) {
			return true
		}
		resolved := parsed.String()
		if !seen[resolved] {
			seen[resolved] = true
			out = append(out, resolved)
		}
		return true
	}

	for _, match := range absoluteURLPattern.FindAll(body, -1) {
		if !keep(string(match)) {
			return out
		}
	}
	for _, match := range relativeURLPattern.FindAllSubmatch(body, -1) {
		// Validation runs on the cleaned form, not the raw match. `'/g,` is the
		// tail of a `.replace(…, '/g,')`-shaped expression: raw it looks like a
		// two-character path, and only once the trailing comma is trimmed is it
		// recognisable as the single-letter regex flag it is.
		candidate := cleanCandidate(string(match[1]))
		if !looksLikeRelativePath(candidate) {
			continue
		}
		if !keep(candidate) {
			return out
		}
	}
	return out
}

// entityDecoder undoes the escaping markup applies to a URL. A query string
// arrives as `a=1&amp;b=2`, and leaving it that way invents a parameter named
// "amp".
//
// This is deliberately narrower than html.UnescapeString: the extraction
// patterns cannot produce `<` or `>`, so decoding `&lt;`/`&gt;` would put back
// exactly the markup fragments the character classes exist to exclude.
var entityDecoder = strings.NewReplacer(
	"&amp;", "&",
	"&#38;", "&",
	"&quot;", "",
	"&apos;", "",
)

// cleanCandidate normalizes one extracted candidate: entity-decoded, and with
// the surrounding syntax's punctuation trimmed off the end.
func cleanCandidate(raw string) string {
	candidate := strings.TrimSpace(raw)
	// Replace allocates unconditionally, so the common case — a URL with no
	// entity in it at all — skips it.
	if strings.IndexByte(candidate, '&') >= 0 {
		candidate = entityDecoder.Replace(candidate)
	}
	return strings.TrimRight(candidate, `.,;:!)\"'`)
}

// looksLikeRelativePath rejects the string literals that begin with a slash but
// are not paths.
//
// A minified bundle is full of them — regular-expression sources, framework
// sentinel values like React's `/$`, single-letter regex flags — and each one
// that survives becomes a request against the target for an endpoint that never
// existed.
func looksLikeRelativePath(candidate string) bool {
	// A scheme-relative reference is host-anchored, so the segment rules below
	// do not apply to it.
	if strings.HasPrefix(candidate, "//") {
		return len(candidate) > 2
	}
	if !strings.HasPrefix(candidate, "/") {
		return false
	}

	rest := candidate[1:]
	// One character after the slash is a regex flag (`/g`, `/i`) far more often
	// than it is a route.
	if len(rest) < 2 {
		return false
	}
	// A path segment starts with a name character. Every other leading byte —
	// `$`, `*`, `&`, `:`, `.`, a space — comes from an expression, not a URL.
	if !isPathStartByte(rest[0]) {
		return false
	}
	return !jsRegexLiteralPattern.MatchString(candidate)
}

// isPathStartByte reports whether b can begin a URL path segment in practice.
func isPathStartByte(b byte) bool {
	return utils.IsAlnum(b) || b == '_' || b == '-' || b == '~'
}

// resolveMinedURL cleans one extracted candidate and resolves it against the
// page it came from, returning nil for anything that is not a fetchable http(s)
// URL or that is a static asset.
func resolveMinedURL(raw string, base *url.URL) *url.URL {
	candidate := cleanCandidate(raw)
	if candidate == "" {
		return nil
	}

	// A scheme-relative reference inherits the page's scheme.
	if strings.HasPrefix(candidate, "//") {
		if base == nil {
			return nil
		}
		candidate = base.Scheme + ":" + candidate
	}

	parsed, err := url.Parse(candidate)
	if err != nil {
		return nil
	}
	if !parsed.IsAbs() {
		if base == nil {
			return nil
		}
		parsed = base.ResolveReference(parsed)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil
	}
	if parsed.Hostname() == "" {
		return nil
	}

	parsed.Fragment = ""
	if junkExtensions[utils.GetExtensionOfPath(parsed.Path)] {
		return nil
	}
	return parsed
}

// minedURLInScope reports whether a mined URL belongs to the domain being
// harvested. Index sources are scoped by their own query; a mined body is not,
// and every page references third-party analytics, fonts and CDNs.
func minedURLInScope(rawURL, domain string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return hostInScope(parsed.Hostname(), domain)
}

// hostInScope compares on a label boundary, so notexample.com is not accepted
// as a subdomain of example.com.
func hostInScope(host, domain string) bool {
	return !archiveHosts[cleanHost(host)] && underDomain(host, domain)
}

func underDomain(host, domain string) bool {
	host, domain = cleanHost(host), cleanHost(domain)
	return host != "" && domain != "" && (host == domain || strings.HasSuffix(host, "."+domain))
}

func cleanHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// parseRobots turns an archived robots.txt into fetchable URLs.
//
// Disallow is the interesting directive: it names paths the site owner did not
// want indexed, which is a different — and frequently more sensitive — set than
// anything a crawler recorded. Sitemap lines are returned too, so the caller can
// follow them.
func parseRobots(body []byte, base *url.URL) (paths, sitemaps []string) {
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		directive, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}

		switch strings.ToLower(strings.TrimSpace(directive)) {
		case "disallow", "allow":
			if resolved := resolveMinedURL(robotsPathPrefix(value), base); resolved != nil {
				paths = append(paths, resolved.String())
			}
		case "sitemap":
			// A Sitemap line carries an absolute URL, so it is resolved as-is
			// rather than through the path cleaner.
			if resolved := resolveMinedURL(value, base); resolved != nil {
				sitemaps = append(sitemaps, resolved.String())
			}
		}
	}
	return paths, sitemaps
}

// robotsPathPrefix reduces a robots.txt pattern to the longest literal prefix
// that is actually fetchable. `/admin/*.php` names a set, not a page, so the
// wildcard and everything after it is dropped and `/admin/` is kept.
func robotsPathPrefix(value string) string {
	if i := strings.IndexAny(value, "*$"); i >= 0 {
		value = value[:i]
	}
	value = strings.TrimSpace(value)
	if value == "" || value == "/" {
		return ""
	}
	if !strings.HasPrefix(value, "/") {
		return ""
	}
	return value
}

// parseSitemap returns the <loc> entries of a sitemap or sitemap index. The two
// are the same document shape, so one parser covers both and the caller decides
// whether an entry is a page or another sitemap.
func parseSitemap(body []byte, base *url.URL, domain string) []string {
	var (
		out  []string
		seen = make(map[string]bool)
	)
	for _, match := range locPattern.FindAllSubmatch(body, -1) {
		parsed := resolveMinedURL(string(match[1]), base)
		if parsed == nil || !hostInScope(parsed.Hostname(), domain) {
			continue
		}
		resolved := parsed.String()
		if seen[resolved] {
			continue
		}
		seen[resolved] = true
		out = append(out, resolved)
		if len(out) >= mineMaxLinksPerBody {
			break
		}
	}
	return out
}

// isSitemapURL reports whether a URL looks like a sitemap document.
func isSitemapURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	lower := strings.ToLower(parsed.Path)
	if !strings.Contains(lower, "sitemap") {
		return false
	}
	return strings.HasSuffix(lower, ".xml") || strings.HasSuffix(lower, ".xml.gz") ||
		strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, "/sitemap")
}

// isRobotsURL reports whether a URL is a robots.txt.
func isRobotsURL(rawURL string) bool {
	// Parsing every row of an index is slow, and few have it.
	if !strings.Contains(rawURL, "%") && !strings.Contains(strings.ToLower(rawURL), "/robots.txt") {
		return false
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return strings.HasSuffix(strings.ToLower(parsed.Path), "/robots.txt")
}

// minePrio orders mining candidates by how many endpoints a body is likely to
// hold. A JavaScript bundle names every route the front end can reach; an HTML
// page names the handful it links to.
type minePrio int

const (
	prioScript minePrio = iota
	prioJSON
	prioXML
	prioOther
	prioCount
)

// mineClass reports how promising a row's body is, and whether it is worth
// reading at all.
//
// Extension and MIME are read once here rather than by a separate worthiness
// check and priority check, which used to scan the same URL string twice per
// candidate across the whole index.
func mineClass(row cdxRow) (minePrio, bool) {
	// A capture that was not a 200 has no useful body.
	if row.Status != "" && row.Status != "200" {
		return prioOther, false
	}

	ext := utils.GetExtensionOfPath(row.URL)
	if junkExtensions[ext] {
		return prioOther, false
	}
	mime := strings.ToLower(row.MIME)

	switch {
	case ext == "js", ext == "mjs", strings.Contains(mime, "javascript"):
		return prioScript, true
	case ext == "json", strings.Contains(mime, "json"):
		return prioJSON, true
	case ext == "xml", strings.Contains(mime, "xml"):
		return prioXML, true
	}

	// HTML and text are where the remaining endpoints are written down. A source
	// that reports no MIME still carries a mineable body; the extension check
	// above already removed the obvious assets.
	switch {
	case mime == "", mime == "unk",
		strings.Contains(mime, "html"),
		strings.Contains(mime, "text/plain"):
		return prioOther, true
	}
	return prioOther, false
}

// selection picks what to mine for one domain, from index rows as they arrive:
// the bodies to read, highest yield first and at most one per path so a page
// captured under many query strings cannot fill the budget, and the hosts whose
// robots.txt history is worth walking.
//
// Those hosts are the domain, the one most likely to have been archived for the
// longest, then the first the index reports.
type selection struct {
	domain string
	limit  int // bodies
	// left is how many more mineable rows are looked at, looked how many were.
	left, looked int
	buckets      [prioCount][]cdxRow
	seen         map[string]bool
	hosts        []string
	// dated is set once a row has a timestamp, without which nothing can be
	// replayed.
	dated bool
}

func newSelection(domain string, limit int) *selection {
	return &selection{domain: domain, limit: limit, left: mineMaxRows, seen: map[string]bool{}, hosts: []string{cleanHost(domain)}}
}

// add looks at one index row. It reports whether the row is certain to be a
// target, which it is only for scripts: nothing found later ranks above them.
func (s *selection) add(row cdxRow) bool {
	if s.left <= 0 {
		return false
	}
	prio, ok := mineClass(row)
	if !ok {
		return false
	}
	s.left--
	s.looked++
	s.dated = s.dated || row.Timestamp != ""
	if len(s.hosts) < mineMaxRobotsHosts {
		if parsed, err := url.Parse(row.URL); err == nil {
			host := cleanHost(parsed.Hostname())
			if host != "" && !slices.Contains(s.hosts, host) && hostInScope(host, s.domain) {
				s.hosts = append(s.hosts, host)
			}
		}
	}
	// A full bucket of scripts leaves room for nothing else.
	if len(s.buckets[prioScript]) >= s.limit {
		return false
	}
	key := minePathKey(row.URL)
	if key == "" || s.seen[key] {
		return false
	}
	s.seen[key] = true
	if len(s.buckets[prio]) >= s.limit {
		return false
	}
	s.buckets[prio] = append(s.buckets[prio], row)
	return prio == prioScript
}

// nextCollection lets another index be looked at, unless the earlier ones gave
// enough to choose from.
func (s *selection) nextCollection() {
	if s.left = 0; s.looked < mineMaxRows {
		s.left = mineMaxRows
	}
}

func (s *selection) targets() []cdxRow {
	rows := slices.Concat(s.buckets[:]...)
	return rows[:min(len(rows), s.limit)]
}

// selections has one selection for each domain of a group.
type selections struct {
	list     []*selection // in the order of the group
	byDomain map[string]*selection
	// host is that of the last row, and under the selections it is offered to:
	// an index lists one host after the other.
	host  string
	under []*selection
	// claimed are the captures that are read already.
	claimed map[capture]bool
}

func selectFor(g group, limit int) *selections {
	all := &selections{byDomain: map[string]*selection{}, claimed: map[capture]bool{}}
	for _, d := range g.names() {
		s := newSelection(d, limit)
		all.list, all.byDomain[d] = append(all.list, s), s
	}
	return all
}

// add offers a row to the domains its host is under, and returns it with those
// it is certain to be a target for.
func (all *selections) add(row cdxRow) mineTarget {
	t := mineTarget{cdxRow: row}
	if len(all.list) > 1 {
		host := rowHost(row.URL)
		if host != all.host || all.under == nil {
			// The first is the domain the index was asked about.
			all.host, all.under = host, all.list[:1:1]
			for d := host; d != ""; d = parentName(d) {
				if s := all.byDomain[d]; s != nil && s != all.list[0] {
					all.under = slices.Insert(all.under, 1, s)
				}
			}
		}
	} else {
		all.under = all.list
	}
	for _, s := range all.under {
		if s.add(row) {
			t.domains = append(t.domains, s.domain)
		}
	}
	return t
}

// drop leaves out the domains that are asked about on their own.
func (all *selections) drop(domains []string) {
	for _, d := range domains {
		delete(all.byDomain, d)
	}
	all.list = slices.DeleteFunc(all.list, func(s *selection) bool { return all.byDomain[s.domain] == nil })
}

// claim reports whether t is sure to be selected and nobody claimed it before.
func (all *selections) claim(t mineTarget) bool {
	c := t.capture()
	if len(t.domains) == 0 || all.claimed[c] {
		return false
	}
	all.claimed[c] = true
	return true
}

// targets joins the selected rows, each once, leaving out the claimed ones.
func (all *selections) targets() []mineTarget {
	var out []mineTarget
	at := map[capture]int{}
	for _, s := range all.list {
		for _, row := range s.targets() {
			c := row.capture()
			if all.claimed[c] {
				continue
			}
			i, ok := at[c]
			if !ok {
				i = len(out)
				at[c] = i
				out = append(out, mineTarget{cdxRow: row})
			}
			out[i].domains = append(out[i].domains, s.domain)
		}
	}
	return out
}

// minePathKey is the host+path identity used to spread selection across distinct
// endpoints instead of query-string variants of one.
//
// This walks the string rather than calling url.Parse: it runs once per index
// row, which is hundreds of thousands of times per domain, and none of the rest
// of a parsed URL is wanted.
func minePathKey(rawURL string) string {
	rest := rawURL
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	host, path, _ := strings.Cut(rest, "/")
	if host == "" {
		return ""
	}
	return strings.ToLower(host) + "/" + path
}

// rowHost is the lowercase host of an index row's URL, without a port.
func rowHost(rawURL string) string {
	_, rest, ok := strings.Cut(rawURL, "://")
	if !ok {
		rest = rawURL
	}
	if i := strings.IndexAny(rest, "/?#:"); i >= 0 {
		rest = rest[:i]
	}
	return strings.ToLower(rest)
}

// readCappedBody reads an archived response, bounded by mineMaxBodyBytes and
// transparently gunzipped. A partial read is kept rather than discarded: a
// truncated bundle still names endpoints.
func readCappedBody(resp *http.Response) []byte {
	body, err := io.ReadAll(io.LimitReader(resp.Body, mineMaxBodyBytes))
	if err != nil && len(body) == 0 {
		return nil
	}
	return decompress(body)
}

// decompress transparently gunzips a body that carries the gzip magic bytes.
// Archived sitemaps are routinely served as .xml.gz, and a WARC member is always
// gzipped, so the callers cannot tell from the URL alone.
func decompress(body []byte) []byte {
	if len(body) < 2 || body[0] != 0x1f || body[1] != 0x8b {
		return body
	}

	reader, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return body
	}
	defer func() { _ = reader.Close() }()

	// A gzip stream can expand enormously, so the same ceiling that bounds a
	// fetched body bounds its expansion.
	expanded, err := io.ReadAll(io.LimitReader(reader, mineMaxBodyBytes))
	if err != nil && len(expanded) == 0 {
		return body
	}
	return expanded
}
