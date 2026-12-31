package harvester

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const (
	// arquivoCDXURL is the Portuguese Web Archive's CDX endpoint. It speaks the
	// same wildcard dialect as the Wayback Machine, so the same `*.host/*` scope
	// works unchanged.
	arquivoCDXURL = "https://arquivo.pt/wayback/cdx"
	// arquivoMaxRows bounds one response. Unlike the Wayback and Common Crawl
	// endpoints, this one has no paging at all — `page` and `offset` are accepted
	// and ignored — so `limit` is the only thing standing between a large domain
	// and an unbounded response body.
	arquivoMaxRows = 5000
	// arquivoServerRows is where the service itself ends an answer without a limit.
	arquivoServerRows = 100000
	arquivoTimeout    = 60 * time.Second
)

// arquivoRecord is one NDJSON row of an Arquivo.pt CDX response.
type arquivoRecord struct {
	URL    string `json:"url"`
	MIME   string `json:"mime"`
	Status string `json:"status"`
}

// ArquivoSource collects URLs from the Portuguese Web Archive (arquivo.pt).
//
// It is a genuinely separate crawl rather than a mirror of the Internet Archive:
// its own crawlers, on their own schedule, with captures the Wayback Machine
// does not hold. That makes it additive for any target, and materially so for
// one with a European footprint.
type ArquivoSource struct {
	client  *http.Client
	baseURL string
	// exhaustive drops arquivoMaxRows. Rows are captures, not URLs, so that bound
	// can hide most of a site's URLs.
	exhaustive bool
	filter     CaptureFilter
}

func (s *ArquivoSource) setExhaustive(on bool)     { s.exhaustive = on }
func (s *ArquivoSource) setFilter(f CaptureFilter) { s.filter = f }

// NewArquivoSource creates a new Arquivo.pt harvester source.
// proxyURL is optional; pass "" for no proxy.
func NewArquivoSource(proxyURL ...string) *ArquivoSource {
	var proxy string
	if len(proxyURL) > 0 {
		proxy = proxyURL[0]
	}
	return &ArquivoSource{
		client:  newStreamClient(arquivoTimeout, proxy),
		baseURL: arquivoCDXURL,
	}
}

func (s *ArquivoSource) Name() string   { return "arquivo" }
func (s *ArquivoSource) NeedsKey() bool { return false }

// Run fetches URLs for the domain from Arquivo.pt.
func (s *ArquivoSource) Run(ctx context.Context, domain string) <-chan Result {
	return runGroup(ctx, s, domain)
}

func (s *ArquivoSource) index(ctx context.Context, g group, results chan<- Result) ([]string, func()) {
	if g.domain == "" {
		return nil, nil
	}
	complete, err := s.query(ctx, g.domain, results)
	if err != nil {
		emit(ctx, results, Result{Source: s.Name(), Error: err})
	}
	return g.unless(complete), nil
}

// query reads the CDX index and emits every in-scope URL it reports. complete is
// whether that is all the archive has.
func (s *ArquivoSource) query(ctx context.Context, domain string, results chan<- Result) (complete bool, err error) {
	// The wildcards are written literally rather than escaped: the CDX API infers
	// its match type from them, so encoding either would turn "this domain and
	// everything under it" into a literal lookup that matches nothing. A domain
	// is a hostname, so it has nothing to escape.
	apiURL := fmt.Sprintf("%s?url=*.%s/*&output=json&fl=url,mime,status", s.baseURL, domain) + s.filter.query(pywbCDX)
	if !s.exhaustive {
		apiURL += fmt.Sprintf("&limit=%d", arquivoMaxRows)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return false, err
	}

	resp, err := getRetry(s.client, req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("arquivo.pt: unexpected status %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	rows := 0
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return false, nil
		default:
		}

		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		rows++

		var record arquivoRecord
		if err := json.Unmarshal(line, &record); err != nil {
			continue
		}
		if record.URL == "" {
			continue
		}
		// The archive answers a wildcard query with hosts that merely sort
		// nearby, so each row is re-checked on a label boundary rather than
		// trusted because the query asked for the right thing.
		if !minedURLInScope(record.URL, domain) {
			continue
		}

		emit(ctx, results, Result{Source: s.Name(), URL: record.URL})
	}
	if err := scanner.Err(); err != nil {
		return false, fmt.Errorf("arquivo.pt: %w", err)
	}
	if rows >= arquivoServerRows {
		return false, fmt.Errorf("arquivo.pt: stopped at its limit of %d captures; the results are incomplete", arquivoServerRows)
	}
	return s.exhaustive || rows < arquivoMaxRows, nil
}
