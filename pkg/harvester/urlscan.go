package harvester

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// urlscanPageSize is how many results to request per page. urlscan caps an
// authenticated search well below the 10000 this used to ask for, and an
// over-large size is rejected outright rather than clamped.
const urlscanPageSize = 1000

// urlscanAnonymousPageSize is the most an unauthenticated search may ask for.
const urlscanAnonymousPageSize = 100

type urlscanResponse struct {
	Results []urlscanResult `json:"results"`
	// Total counts every match, up to 10000; HasMore only says whether there are
	// more than that, not whether another page follows.
	Total   int  `json:"total"`
	HasMore bool `json:"has_more"`
}

type urlscanResult struct {
	Page urlscanPage `json:"page"`
	Task urlscanTask `json:"task"`
	// Sort is kept as raw JSON. Decoding it into `any` turns the millisecond
	// timestamp into a float64, and reformatting that number is how a
	// search_after cursor becomes a 400 — or, when the field is a string rather
	// than a number, a panic on the type assertion.
	Sort []json.RawMessage `json:"sort"`
}

type urlscanPage struct {
	URL      string `json:"url"`
	Status   string `json:"status"`
	MIMEType string `json:"mimeType"`
}

type urlscanTask struct {
	Time string `json:"time"`
	// URL is what was submitted for scanning, which can differ from the URL
	// that finally loaded after redirects.
	URL string `json:"url"`
}

const urlscanSearchURL = "https://urlscan.io/api/v1/search/"

// URLScanSource collects URLs from the URLScan.io API.
type URLScanSource struct {
	apiKey string
	filter CaptureFilter
	client *http.Client
	// baseURL is overridable so tests can stand in for the live service, the
	// same seam CommonCrawlSource and ArquivoSource use; production callers take
	// the default.
	baseURL string
}

// NewURLScanSource creates a new URLScan.io harvester source.
// proxyURL is optional; pass "" for no proxy.
func NewURLScanSource(apiKey string, proxyURL ...string) *URLScanSource {
	var proxy string
	if len(proxyURL) > 0 {
		proxy = proxyURL[0]
	}
	return &URLScanSource{
		apiKey:  apiKey,
		client:  NewHTTPClient(60*time.Second, proxy),
		baseURL: urlscanSearchURL,
	}
}

func (s *URLScanSource) Name() string   { return "urlscan" }
func (s *URLScanSource) NeedsKey() bool { return true }

func (s *URLScanSource) setFilter(f CaptureFilter) { s.filter = f }

// Run fetches URLs for the domain from URLScan.io.
func (s *URLScanSource) Run(ctx context.Context, domain string) <-chan Result {
	return runGroup(ctx, s, domain)
}

func (s *URLScanSource) index(ctx context.Context, g group, results chan<- Result) ([]string, func()) {
	complete, err := s.search(ctx, g.domain, results)
	if err != nil {
		emit(ctx, results, Result{Source: s.Name(), Error: err})
	}
	return g.unless(complete), nil
}

// search reads the pages of one search. complete is whether that is every scan of
// the domain and the names below it.
func (s *URLScanSource) search(ctx context.Context, domain string, results chan<- Result) (complete bool, err error) {
	var searchAfter string
	read := 0
	// page.domain, not domain. urlscan's bare `domain:` operator matches every
	// domain a scan *contacted*, so a scan of an unrelated site that merely
	// loaded a script from this one is a hit. Those pages are then discarded
	// downstream for being out of scope, after their pagination has already
	// been paid for — and against a busy domain that is enough to hit the
	// 10000-result ceiling before the in-scope results are exhausted.
	size := urlscanPageSize
	if s.apiKey == "" {
		size = urlscanAnonymousPageSize
	}
	baseURL := fmt.Sprintf("%s?q=page.domain:%s&size=%d", s.baseURL, domain, size)

	for {
		select {
		case <-ctx.Done():
			return false, nil
		default:
		}

		apiURL := baseURL
		if searchAfter != "" {
			apiURL = fmt.Sprintf("%s&search_after=%s", apiURL, searchAfter)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
		if err != nil {
			return false, err
		}
		if s.apiKey != "" {
			req.Header.Set("API-Key", s.apiKey)
		}

		resp, err := getRetry(s.client, req)
		if err != nil {
			return false, err
		}

		if resp.StatusCode == http.StatusTooManyRequests {
			_ = resp.Body.Close()
			return false, fmt.Errorf("urlscan rate limited")
		}
		// A refusal is JSON too, and would decode to "no results".
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return false, fmt.Errorf("urlscan: unexpected status %d", resp.StatusCode)
		}

		var data urlscanResponse
		if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
			_ = resp.Body.Close()
			return false, err
		}
		_ = resp.Body.Close()

		read += len(data.Results)
		complete = !data.HasMore && read >= data.Total
		if len(data.Results) == 0 {
			return complete, nil
		}

		for _, r := range data.Results {
			// Both URLs are taken: the task URL is what was submitted and the
			// page URL is where it ended up, so a redirect chain contributes
			// its start as well as its destination.
			if !s.filter.keeps(r.Task.Time, r.Page.Status, r.Page.MIMEType) {
				continue
			}
			urls := []string{r.Page.URL, r.Task.URL}
			if s.filter.Active() {
				urls = urls[:1] // the answer described is the final page's
			}
			for _, candidate := range urls {
				if candidate != "" {
					emit(ctx, results, Result{Source: s.Name(), URL: candidate})
				}
			}
		}

		// Pagination is cursor-based: the last result's sort values become the
		// search_after of the next request, preserved exactly as the server
		// sent them.
		next := urlscanCursor(data.Results[len(data.Results)-1].Sort)
		if complete || next == "" || next == searchAfter {
			return complete, nil
		}
		searchAfter = next
	}
}

// urlscanCursor joins urlscan's sort values into a search_after cursor. A string
// value arrives quoted and the cursor takes the bare text; a number is passed
// through byte for byte, because reformatting it is what turns a valid cursor
// into a rejected one.
func urlscanCursor(sort []json.RawMessage) string {
	if len(sort) == 0 {
		return ""
	}

	parts := make([]string, 0, len(sort))
	for _, raw := range sort {
		value := strings.TrimSpace(string(raw))
		if unquoted, err := strconv.Unquote(value); err == nil {
			value = unquoted
		}
		parts = append(parts, value)
	}
	return strings.Join(parts, ",")
}
