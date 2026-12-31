package harvester

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sourcegraph/conc"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"go.uber.org/zap"
)

const (
	ccIndexURL     = "https://index.commoncrawl.org/collinfo.json"
	ccMaxYearsBack = 5
	ccFirstYear    = 2008
	// ccDataURL serves the WARC files the index points into. Every index row
	// carries the filename, byte offset and length of its record, so one ranged
	// request retrieves exactly one archived response — a few kilobytes, not the
	// multi-gigabyte file it lives in.
	ccDataURL = "https://data.commoncrawl.org/"
	// ccMineMaxRecords caps WARC records fetched per domain.
	ccMineMaxRecords = 20
	// ccPagedRows is how many rows the first page of an index answer has at least
	// when others follow it: pages are 5 blocks of 3000 rows, of which only the
	// outer ones can be part-filled. Below it no page count is asked for.
	ccPagedRows = 3000
)

type ccIndexEntry struct {
	ID     string `json:"id"`
	APIURL string `json:"cdx-api"`
	// From and To are when the crawl ran, as in 2024-11-01T03:22:12.
	From string `json:"from"`
	To   string `json:"to"`
}

// ccRecord is one NDJSON row of a Common Crawl CDX response.
type ccRecord struct {
	URL      string `json:"url"`
	MIME     string `json:"mime"`
	Status   string `json:"status"`
	Filename string `json:"filename"`
	Offset   string `json:"offset"`
	Length   string `json:"length"`
	Error    string `json:"error"`
}

// CommonCrawlSource collects URLs from the Common Crawl CDX index.
type CommonCrawlSource struct {
	client *http.Client
	// indexURL and dataURL are overridable so tests can stand in for the live
	// service; production callers take the defaults.
	indexURL string
	dataURL  string
	// collections is Options.CCCollections.
	collections int
	// exhaustive reads every page of each collection; the index sends only the
	// first unless asked. maxRows then stops it between pages; 0 is unbounded.
	exhaustive bool
	filter     CaptureFilter
	// refused is set once the index turns a request away. It blocks, for hours,
	// whoever keeps asking, so nothing more is sent, for any domain.
	refused atomic.Bool
	maxRows int

	// turn is held for a whole index answer: the index is asked one thing at a
	// time, whatever the number of domains.
	turn    sync.Mutex
	indexes []ccIndexEntry // once fetched
	// mining bounds the reads from the other host, dataURL, in an exhaustive
	// harvest.
	mining slots
}

func (s *CommonCrawlSource) setExhaustive(on bool) {
	if s.exhaustive, s.mining = on, nil; on {
		s.mining = make(slots, mineConcurrency)
	}
}
func (s *CommonCrawlSource) setFilter(f CaptureFilter)   { s.filter = f }
func (s *CommonCrawlSource) setCDXBounds(_, maxRows int) { s.maxRows = maxRows }

// selectCollections picks the index APIs to query from indexes, which Common
// Crawl lists newest first: every one for a negative n, the n newest, or for
// zero the newest of each of the last ccMaxYearsBack years.
//
// A date range leaves only the collections crawled within it, and zero then means
// the newest of every such year.
func selectCollections(indexes []ccIndexEntry, n, currentYear int, f CaptureFilter) []string {
	yearsBack := ccMaxYearsBack
	if f.From != "" || f.To != "" {
		indexes = slices.DeleteFunc(slices.Clone(indexes), func(c ccIndexEntry) bool { return !f.inRange(c.From, c.To) })
		yearsBack = currentYear - ccFirstYear + 1
	}
	if n < 0 || n > len(indexes) {
		n = len(indexes)
	}
	var apis []string
	if n > 0 {
		for _, idx := range indexes[:n] {
			apis = append(apis, idx.APIURL)
		}
		return apis
	}
	for i := range yearsBack {
		year := strconv.Itoa(currentYear - i)
		for _, idx := range indexes {
			if strings.Contains(idx.ID, year) {
				apis = append(apis, idx.APIURL)
				break
			}
		}
	}
	return apis
}

// NewCommonCrawlSource creates a new Common Crawl harvester source.
// proxyURL is optional; pass "" for no proxy.
func NewCommonCrawlSource(proxyURL ...string) *CommonCrawlSource {
	var proxy string
	if len(proxyURL) > 0 {
		proxy = proxyURL[0]
	}
	return &CommonCrawlSource{
		client:   newStreamClient(60*time.Second, proxy),
		indexURL: ccIndexURL,
		dataURL:  ccDataURL,
	}
}

func (s *CommonCrawlSource) Name() string   { return "commoncrawl" }
func (s *CommonCrawlSource) NeedsKey() bool { return false }

// Run fetches URLs for the domain from Common Crawl indices.
func (s *CommonCrawlSource) Run(ctx context.Context, domain string) <-chan Result {
	return runGroup(ctx, s, domain)
}

// index leaves no domain uncovered: what a collection did not tell about g is asked
// for right away.
func (s *CommonCrawlSource) index(ctx context.Context, g group, results chan<- Result) ([]string, func()) {
	indexes, err := s.fetchIndexes(ctx)
	if err == nil && s.refused.Load() {
		err = errCCRefused
	}
	if err != nil {
		emit(ctx, results, Result{Source: s.Name(), Error: fmt.Errorf("fetch indexes: %w", err)})
		return nil, nil // the names below would be told the same
	}

	var early conc.WaitGroup
	fetch, e := s.miner(ctx, results)
	sel := selectFor(g, ccMineMaxRecords)
	sent := map[capture]bool{}
	keep := func(row cdxRow) {
		t := sel.add(row)
		// A scan waits: its caps keep what comes first, and that is to be the index.
		if s.exhaustive && !s.filter.Active() && len(t.domains) > 0 && !sent[row.capture()] {
			sent[row.capture()] = true
			early.Go(func() { mineExtracted([]mineTarget{t}, fetch, e) })
		}
	}

	read := map[string]int{}
	for _, apiURL := range selectCollections(indexes, s.collections, time.Now().Year(), s.filter) {
		if ctx.Err() != nil || s.refused.Load() {
			break // a refusal itself has been reported
		}
		for _, one := range sel.list {
			one.nextCollection()
		}
		s.queryGroup(ctx, apiURL, g, read, keep, results)
	}

	return nil, func() {
		// URLs written in a body have no date, status or type to filter by.
		if !s.filter.Active() {
			mineExtracted(sel.targets(sent), fetch, e)
		}
		early.Wait()
	}
}

// queryGroup asks one collection about g, and about the domains below it if that
// did not tell all.
func (s *CommonCrawlSource) queryGroup(ctx context.Context, apiURL string, g group, read map[string]int, keep func(cdxRow), results chan<- Result) {
	if s.queryIndex(ctx, apiURL, g, read, keep, results) {
		return
	}
	for _, below := range groupDomains(g.below) {
		if ctx.Err() == nil && !s.refused.Load() {
			s.queryGroup(ctx, apiURL, below, read, keep, results)
		}
	}
}

var errCCRefused = errors.New("commoncrawl index: not asked, it refused an earlier request")

// ask sends an index request unless one was refused before.
func (s *CommonCrawlSource) ask(req *http.Request) (*http.Response, error) {
	if s.refused.Load() {
		return nil, errCCRefused
	}
	final := []int{http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable}
	resp, err := getRetry(s.client, req, final...)
	var ne net.Error
	timedOut := errors.As(err, &ne) && ne.Timeout()
	if (err != nil && !timedOut && req.Context().Err() == nil) || (err == nil && slices.Contains(final, resp.StatusCode)) {
		s.refused.Store(true)
	}
	return resp, err
}

func (s *CommonCrawlSource) fetchIndexes(ctx context.Context) ([]ccIndexEntry, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	if s.indexes != nil {
		return s.indexes, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.indexURL, nil)
	if err != nil {
		return nil, err
	}

	resp, err := s.ask(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	var indexes []ccIndexEntry
	if err := json.NewDecoder(resp.Body).Decode(&indexes); err != nil {
		return nil, err
	}
	s.indexes = indexes
	return indexes, nil
}

// queryIndex reads one collection, emitting every URL it reports and handing the
// rows to keep so the WARC mining pass can locate the bodies worth reading. It
// reports whether that was everything the collection has.
//
// The response is NDJSON rather than plain text because the filename/offset/length
// triple is what makes mining possible, and those fields only exist in the JSON
// form.
//
// read counts the rows of all collections by domain, for the row cap.
func (s *CommonCrawlSource) queryIndex(ctx context.Context, apiURL string, g group, read map[string]int, keep func(cdxRow), results chan<- Result) bool {
	domain := g.domain
	searchURL := fmt.Sprintf("%s?url=*.%s&output=json&fl=url,mime,status,filename,offset,length", apiURL, domain) + s.filter.query(pywbCDX)
	n, whole := s.queryPage(ctx, searchURL, keep, results)
	read[domain] += n
	if !whole || n < ccPagedRows {
		return whole
	}
	if !s.exhaustive {
		return false
	}
	pages, err := s.numPages(ctx, searchURL)
	if err != nil {
		emit(ctx, results, Result{Source: s.Name(), Error: fmt.Errorf("page count: %w", err)})
		return false
	}
	if len(g.below) == 0 {
		keep = nil // the first page fills the mining budget on its own
	}
	for page := 1; page < pages; page++ {
		if ctx.Err() != nil || s.refused.Load() {
			return false
		}
		if s.maxRows > 0 && read[domain] >= s.maxRows {
			emit(ctx, results, Result{Source: s.Name(), Limit: LimitCDXMaxRows})
			return false
		}
		n, ok := s.queryPage(ctx, fmt.Sprintf("%s&page=%d", searchURL, page), keep, results)
		read[domain] += n
		whole = whole && ok
	}
	return whole
}

// numPages asks how many pages searchURL's answer has.
func (s *CommonCrawlSource) numPages(ctx context.Context, searchURL string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, searchURL+"&showNumPages=true", nil)
	if err != nil {
		return 0, err
	}
	s.turn.Lock()
	defer s.turn.Unlock()
	resp, err := s.ask(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	var info struct {
		Pages int `json:"pages"`
	}
	err = json.NewDecoder(resp.Body).Decode(&info)
	return info.Pages, err
}

// queryPage reads one page of the index, returning how many rows it had and
// whether it was read to its end. keep, which may be nil, gets the rows.
func (s *CommonCrawlSource) queryPage(ctx context.Context, searchURL string, keep func(cdxRow), results chan<- Result) (int, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, searchURL, nil)
	if err != nil {
		emit(ctx, results, Result{Source: s.Name(), Error: err})
		return 0, false
	}

	s.turn.Lock()
	defer s.turn.Unlock()
	if ctx.Err() != nil {
		return 0, false
	}
	resp, err := s.ask(req)
	if err != nil {
		emit(ctx, results, Result{Source: s.Name(), Error: err})
		return 0, false
	}
	defer func() { _ = resp.Body.Close() }()

	// A collection with nothing for the domain answers 404, which is an empty
	// result rather than a failure worth reporting.
	if resp.StatusCode == http.StatusNotFound {
		return 0, true
	}
	if resp.StatusCode != http.StatusOK {
		emit(ctx, results, Result{Source: s.Name(), Error: fmt.Errorf("commoncrawl index: unexpected status %d", resp.StatusCode)})
		return 0, false
	}

	n := 0
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		if ctx.Err() != nil {
			return n, false
		}

		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		var record ccRecord
		if err := json.Unmarshal(line, &record); err != nil {
			continue
		}
		if record.Error != "" || record.URL == "" {
			continue
		}

		n++
		if keep != nil {
			keep(cdxRow{
				URL:      record.URL,
				MIME:     record.MIME,
				Status:   record.Status,
				Filename: record.Filename,
				Offset:   record.Offset,
				Length:   record.Length,
			})
		}

		emit(ctx, results, Result{Source: s.Name(), URL: record.URL})
	}
	if err := scanner.Err(); err != nil {
		emit(ctx, results, Result{Source: s.Name(), Error: fmt.Errorf("commoncrawl index: %w", err)})
		return n, false
	}
	return n, true
}

// miner returns how a bounded selection of archived responses is read out of the
// WARC files, and where the URLs written inside them go.
//
// Common Crawl's index is a list of pages it fetched; the pages themselves hold
// the links, forms and script-built endpoints that were never fetched and so
// never indexed. Retrieving one costs a single ranged request against a public
// bucket — no key, no crawl of the live site.
func (s *CommonCrawlSource) miner(ctx context.Context, results chan<- Result) (func(cdxRow) []byte, emitter) {
	mining := s.mining
	if mining == nil {
		mining = make(slots, mineConcurrency)
	}
	return func(row cdxRow) []byte {
		return mining.do(ctx, func() []byte { return s.fetchWARCRecord(ctx, row) })
	}, emitter{ctx: ctx, ch: results, source: s.Name()}
}

// fetchWARCRecord retrieves and unwraps the archived response one index row
// points at.
func (s *CommonCrawlSource) fetchWARCRecord(ctx context.Context, row cdxRow) []byte {
	offset, err := strconv.ParseInt(row.Offset, 10, 64)
	if err != nil {
		return nil
	}
	length, err := strconv.ParseInt(row.Length, 10, 64)
	if err != nil || length <= 0 || length > mineMaxBodyBytes {
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.dataURL+row.Filename, nil)
	if err != nil {
		return nil
	}
	// The record is one gzip member inside the WARC, so the range must cover it
	// exactly: a short read leaves a truncated stream that will not inflate.
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+length-1))

	resp, err := s.client.Do(req)
	if err != nil {
		zap.L().Debug("CommonCrawl: WARC fetch failed", zap.String("url", row.URL), zap.Error(err))
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	// Anything but 206 means the range was ignored, and the body would then be
	// the whole multi-gigabyte file.
	if resp.StatusCode != http.StatusPartialContent {
		return nil
	}
	return warcResponseBody(readCappedBody(resp))
}

// warcResponseBody peels the two header blocks off a WARC response record: the
// WARC record headers, then the archived HTTP response's own headers. What
// remains is the body as the server sent it.
func warcResponseBody(record []byte) []byte {
	// Both separators appear in the wild — the spec says CRLF, but some writers
	// emit bare LF — and httpmsg's parser already handles either, plus the
	// end-of-buffer edge case.
	for range 2 {
		idx := httpmsg.FindHeaderBodySeparator(record, 0)
		if idx < 0 {
			return nil
		}
		record = record[idx:]
	}
	return record
}
