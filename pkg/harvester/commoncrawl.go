package harvester

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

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
}

func (s *CommonCrawlSource) setExhaustive(on bool)       { s.exhaustive = on }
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
		client:   NewHTTPClient(60*time.Second, proxy),
		indexURL: ccIndexURL,
		dataURL:  ccDataURL,
	}
}

func (s *CommonCrawlSource) Name() string   { return "commoncrawl" }
func (s *CommonCrawlSource) NeedsKey() bool { return false }

// Run fetches URLs for the domain from Common Crawl indices.
func (s *CommonCrawlSource) Run(ctx context.Context, domain string) <-chan Result {
	results := make(chan Result)

	go func() {
		defer close(results)

		// Fetch index list
		indexes, err := s.fetchIndexes(ctx)
		if err != nil {
			results <- Result{Source: s.Name(), Error: fmt.Errorf("fetch indexes: %w", err)}
			return
		}

		// Query each selected index
		var rows []cdxRow
		read := 0
		for _, apiURL := range selectCollections(indexes, s.collections, time.Now().Year(), s.filter) {
			select {
			case <-ctx.Done():
				return
			default:
			}

			if s.refused.Load() {
				break // the refusal itself has been reported
			}

			// The cap is on the accumulator, not on each collection: five
			// collections each filling their own budget would retain five times
			// what the selection actually reads.
			if len(rows) < mineMaxRows {
				rows = append(rows, s.queryIndex(ctx, apiURL, domain, &read, results)...)
			} else {
				s.queryIndex(ctx, apiURL, domain, &read, results)
			}
		}

		// URLs written in a body have no date, status or type to filter by.
		if !s.filter.Active() {
			s.mineWARCs(ctx, domain, rows, results)
		}
	}()

	return results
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
	return indexes, nil
}

// queryIndex reads one collection, emitting every URL it reports and returning
// the rows so the WARC mining pass can locate the bodies worth reading.
//
// The response is NDJSON rather than plain text because the filename/offset/length
// triple is what makes mining possible, and those fields only exist in the JSON
// form.
//
// read counts the rows of all collections, for the row cap.
func (s *CommonCrawlSource) queryIndex(ctx context.Context, apiURL, domain string, read *int, results chan<- Result) []cdxRow {
	searchURL := fmt.Sprintf("%s?url=*.%s&output=json&fl=url,mime,status,filename,offset,length", apiURL, domain) + s.filter.query(pywbCDX)
	rows, n := s.queryPage(ctx, searchURL, results)
	*read += n
	if !s.exhaustive || n < ccPagedRows {
		return rows
	}
	pages, err := s.numPages(ctx, searchURL)
	if err != nil {
		emit(ctx, results, Result{Source: s.Name(), Error: fmt.Errorf("page count: %w", err)})
		return rows
	}
	for page := 1; page < pages && ctx.Err() == nil && !s.refused.Load(); page++ {
		if s.maxRows > 0 && *read >= s.maxRows {
			emit(ctx, results, Result{Source: s.Name(), Limit: LimitCDXMaxRows})
			break
		}
		// The first page fills the mining budget on its own.
		_, n := s.queryPage(ctx, fmt.Sprintf("%s&page=%d", searchURL, page), results)
		*read += n
	}
	return rows
}

// numPages asks how many pages searchURL's answer has.
func (s *CommonCrawlSource) numPages(ctx context.Context, searchURL string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, searchURL+"&showNumPages=true", nil)
	if err != nil {
		return 0, err
	}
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

// queryPage reads one page of the index, returning its mineable rows and how
// many it had in all.
func (s *CommonCrawlSource) queryPage(ctx context.Context, searchURL string, results chan<- Result) ([]cdxRow, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, searchURL, nil)
	if err != nil {
		results <- Result{Source: s.Name(), Error: err}
		return nil, 0
	}

	resp, err := s.ask(req)
	if err != nil {
		results <- Result{Source: s.Name(), Error: err}
		return nil, 0
	}
	defer func() { _ = resp.Body.Close() }()

	// A collection with nothing for the domain answers 404, which is an empty
	// result rather than a failure worth reporting.
	if resp.StatusCode == http.StatusNotFound {
		return nil, 0
	}
	if resp.StatusCode != http.StatusOK {
		emit(ctx, results, Result{Source: s.Name(), Error: fmt.Errorf("commoncrawl index: unexpected status %d", resp.StatusCode)})
		return nil, 0
	}

	var rows []cdxRow
	n := 0

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return rows, n
		default:
		}

		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		var record ccRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			continue
		}
		if record.Error != "" || record.URL == "" {
			continue
		}

		n++

		// Only mineable rows are retained — see the same filter in wayback.go.
		row := cdxRow{
			URL:      record.URL,
			MIME:     record.MIME,
			Status:   record.Status,
			Filename: record.Filename,
			Offset:   record.Offset,
			Length:   record.Length,
		}
		if mineWorthy(row) && len(rows) < mineMaxRows {
			rows = append(rows, row)
		}

		emit(ctx, results, Result{Source: s.Name(), URL: record.URL})
	}
	if err := scanner.Err(); err != nil {
		emit(ctx, results, Result{Source: s.Name(), Error: fmt.Errorf("commoncrawl index: %w", err)})
	}

	return rows, n
}

// mineWARCs reads a bounded selection of archived responses out of the WARC
// files and emits the URLs written inside them.
//
// Common Crawl's index is a list of pages it fetched; the pages themselves hold
// the links, forms and script-built endpoints that were never fetched and so
// never indexed. Retrieving one costs a single ranged request against a public
// bucket — no key, no crawl of the live site.
func (s *CommonCrawlSource) mineWARCs(ctx context.Context, domain string, rows []cdxRow, results chan<- Result) {
	e := emitter{ctx: ctx, ch: results, source: s.Name()}
	mineExtracted(domain, selectMineTargets(rows, ccMineMaxRecords), func(row cdxRow) []byte {
		return s.fetchWARCRecord(ctx, row)
	}, e)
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
