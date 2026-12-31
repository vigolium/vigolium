package harvester

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/sourcegraph/conc"
	"golang.org/x/net/publicsuffix"
)

const (
	ghostArchiveURL = "https://ghostarchive.org"
	// ghostArchiveMaxPages bounds the search crawl. The site wraps around to its
	// first page past the end, so it needs a bound of its own.
	ghostArchiveMaxPages = 20
	// ghostArchiveMaxWARCs caps the captures whose WARC is read per domain.
	ghostArchiveMaxWARCs = 25
	ghostArchiveMaxPage  = 4 << 20
	ghostArchiveMaxWARC  = 64 << 20
	ghostArchiveWorkers  = 6
)

// ghostArchiveLink matches a search result: the archive path and the URL that
// was captured.
var ghostArchiveLink = regexp.MustCompile(`<a href="(/archive/[^"]+)">([^<]+)</a>`)

// GhostArchiveSource collects URLs from ghostarchive.org.
//
// The site has no API, so its search pages are parsed. What makes it worth it is
// the WARC behind each capture: it records every request the browser made while
// loading the page (XHR calls, JSON endpoints, script URLs built at run time),
// which no CDX index lists because those only index the page itself.
//
// Ported from metabigor.
type GhostArchiveSource struct {
	client  *http.Client
	baseURL string
	// mining bounds the WARC downloads of all domains in an exhaustive harvest.
	mining slots
}

func (s *GhostArchiveSource) setExhaustive(on bool) {
	if s.mining = nil; on {
		s.mining = make(slots, ghostArchiveWorkers)
	}
}

// NewGhostArchiveSource creates a GhostArchive harvester source.
// proxyURL is optional; pass "" for no proxy.
func NewGhostArchiveSource(proxyURL string) *GhostArchiveSource {
	return &GhostArchiveSource{client: NewHTTPClient(60*time.Second, proxyURL), baseURL: ghostArchiveURL}
}

func (s *GhostArchiveSource) Name() string   { return "ghostarchive" }
func (s *GhostArchiveSource) NeedsKey() bool { return false }

// Run fetches URLs for the domain from GhostArchive.
func (s *GhostArchiveSource) Run(ctx context.Context, domain string) <-chan Result {
	return runGroup(ctx, s, domain)
}

// index reads the search pages, and the WARCs they name while the next page is
// asked for.
func (s *GhostArchiveSource) index(ctx context.Context, g group, results chan<- Result) ([]string, func()) {
	var (
		wg      conc.WaitGroup
		workers = s.mining
		read    = map[string]int{} // WARCs by domain
	)
	if workers == nil {
		workers = make(slots, ghostArchiveWorkers)
	}
	complete, err := s.search(ctx, g.domain, results, func(path, captured string) {
		wanted := false
		for _, d := range g.names() {
			if read[d] < ghostArchiveMaxWARCs && minedURLInScope(captured, d) {
				read[d]++
				wanted = true
			}
		}
		if wanted {
			wg.Go(func() {
				workers.do(ctx, func() []byte {
					if err := s.mineWARC(ctx, g.domain, path, results); err != nil {
						emit(ctx, results, Result{Source: s.Name(), Error: err})
					}
					return nil
				})
			})
		}
	})
	if err != nil {
		emit(ctx, results, Result{Source: s.Name(), Error: err})
	}
	return g.unless(complete), wg.Wait
}

func (s *GhostArchiveSource) get(ctx context.Context, rawURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	// Keeps the markup in the plain form the parser expects.
	req.Header.Set("Cookie", "theme=original")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("ghostarchive: unexpected status %d", resp.StatusCode)
	}
	return resp, nil
}

// search walks the result pages, emitting each captured URL and handing it to
// found with its archive path. complete is whether it saw the last page; an error
// keeps what earlier pages gave.
func (s *GhostArchiveSource) search(ctx context.Context, domain string, results chan<- Result, found func(path, captured string)) (complete bool, err error) {
	// A leading dot anchors a registrable domain on a label boundary.
	term := domain
	if apex, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil && apex == domain {
		term = "." + domain
	}
	seen := map[string]bool{}
	for page := range ghostArchiveMaxPages {
		resp, err := s.get(ctx, fmt.Sprintf("%s/search?term=%s&page=%d", s.baseURL, url.QueryEscape(term), page))
		if err != nil {
			return false, err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, ghostArchiveMaxPage))
		_ = resp.Body.Close()
		if err != nil {
			return false, err
		}
		body := string(raw)
		if strings.Contains(strings.ToLower(body), "under maintenance") {
			return false, errors.New("ghostarchive: under maintenance")
		}
		fresh := false
		for _, m := range ghostArchiveLink.FindAllStringSubmatch(body, -1) {
			path, captured := m[1], html.UnescapeString(strings.TrimSpace(m[2]))
			if seen[path] {
				continue
			}
			seen[path], fresh = true, true
			if !minedURLInScope(captured, domain) {
				continue
			}
			emit(ctx, results, Result{Source: s.Name(), URL: captured})
			found(path, captured)
		}
		if !fresh || !strings.Contains(body, "Next Page") {
			return true, nil
		}
	}
	return false, nil
}

// mineWARC emits the in-scope URLs a capture's browser requested.
func (s *GhostArchiveSource) mineWARC(ctx context.Context, domain, path string, results chan<- Result) error {
	resp, err := s.get(ctx, s.baseURL+strings.Replace(path, "/archive", "/chimurai4", 1)+".warc")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return scanWARCTargets(io.LimitReader(resp.Body, ghostArchiveMaxWARC), func(target string) {
		if minedURLInScope(target, domain) {
			emit(ctx, results, Result{Source: s.Name(), URL: target, Mined: true})
		}
	})
}

// scanWARCTargets calls fn with the target URI of each response record in an
// uncompressed WARC. Only record headers are looked at: a header block opens
// with a WARC/ version line and closes at the first blank one.
func scanWARCTargets(r io.Reader, fn func(string)) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var (
		inHeader, isResponse, continued bool
		target                          string
	)
	for {
		// Payload lines can be arbitrarily long; ReadLine hands them over in
		// pieces, and only the first piece can be a header.
		line, more, err := br.ReadLine()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		start := !continued
		continued = more
		if !start {
			continue
		}
		if bytes.HasPrefix(line, []byte("WARC/")) {
			inHeader, isResponse, target = true, false, ""
			continue
		}
		if !inHeader {
			continue
		}
		if len(line) == 0 {
			if isResponse && target != "" {
				fn(target)
			}
			inHeader = false
			continue
		}
		name, value, _ := strings.Cut(string(line), ":")
		value = strings.TrimSpace(value)
		switch strings.ToLower(name) {
		case "warc-type":
			isResponse = value == "response"
		case "warc-target-uri":
			target = strings.Trim(value, "<>")
		}
	}
}
