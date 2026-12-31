package harvester

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/sourcegraph/conc/pool"
	"golang.org/x/net/publicsuffix"
)

const (
	alienvaultBaseURL = "https://otx.alienvault.com/api/v1/indicators"
	// alienvaultPageSize is OTX's maximum; without a limit it sends 10 a page.
	alienvaultPageSize = 500
	// alienvaultPagesAtOnce is small beside the 10000 requests an hour a key has.
	alienvaultPagesAtOnce = 4
)

type alienvaultResponse struct {
	URLList []alienvaultURL `json:"url_list"`
	HasNext bool            `json:"has_next"`
	// FullSize counts the URLs of every page.
	FullSize int `json:"full_size"`
}

type alienvaultURL struct {
	URL string `json:"url"`
}

// AlienVaultSource collects URLs from the AlienVault OTX API.
type AlienVaultSource struct {
	apiKey string
	client *http.Client
	// baseURL is overridable so tests can stand in for the live service.
	baseURL string
}

// NewAlienVaultSource creates a new AlienVault OTX harvester source.
// apiKey and proxyURL are optional; pass "" for none.
func NewAlienVaultSource(apiKey string, proxyURL ...string) *AlienVaultSource {
	var proxy string
	if len(proxyURL) > 0 {
		proxy = proxyURL[0]
	}
	return &AlienVaultSource{
		apiKey:  apiKey,
		client:  NewHTTPClient(60*time.Second, proxy),
		baseURL: alienvaultBaseURL,
	}
}

// otxKind is the indicator type OTX files a name under: "domain" for one a
// registry sells, "hostname" for one below it.
func otxKind(name string) string {
	if apex, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil && apex != name {
		return "hostname"
	}
	return "domain"
}

func (s *AlienVaultSource) Name() string   { return "alienvault" }
func (s *AlienVaultSource) NeedsKey() bool { return false }

// Run fetches URLs for the domain from AlienVault OTX.
func (s *AlienVaultSource) Run(ctx context.Context, domain string) <-chan Result {
	return stream(func(results chan<- Result) {
		if err := s.pages(ctx, domain, results); err != nil {
			emit(ctx, results, Result{Source: s.Name(), Error: err})
		}
	})
}

// pages reads the first page, then those its count names a few at a time, then
// whatever still follows.
func (s *AlienVaultSource) pages(ctx context.Context, domain string, results chan<- Result) error {
	more, total, err := s.page(ctx, domain, 1, results)
	next := 2
	if last := (total + alienvaultPageSize - 1) / alienvaultPageSize; err == nil && more && last > next {
		p := pool.New().WithMaxGoroutines(alienvaultPagesAtOnce).WithErrors().WithFirstError()
		var lastMore atomic.Bool
		var failed atomic.Bool
		for ; next <= last; next++ {
			n := next
			p.Go(func() error {
				if failed.Load() || ctx.Err() != nil {
					return nil
				}
				more, _, err := s.page(ctx, domain, n, results)
				if err != nil {
					failed.Store(true)
				}
				if n == last {
					lastMore.Store(more)
				}
				return err
			})
		}
		err, more = p.Wait(), lastMore.Load()
	}
	for ; err == nil && more && ctx.Err() == nil; next++ {
		more, _, err = s.page(ctx, domain, next, results)
	}
	return err
}

// page emits one page. It reports whether another follows, and how many URLs all
// pages have.
func (s *AlienVaultSource) page(ctx context.Context, domain string, page int, results chan<- Result) (more bool, total int, err error) {
	apiURL := fmt.Sprintf("%s/%s/%s/url_list?limit=%d&page=%d", s.baseURL, otxKind(domain), domain, alienvaultPageSize, page)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return false, 0, err
	}
	if s.apiKey != "" {
		req.Header.Set("X-OTX-API-KEY", s.apiKey)
	}

	resp, err := getRetry(s.client, req)
	if err != nil {
		return false, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	// OTX answers 404 for a domain it has never seen. Any other status
	// has to be an error here: its JSON body decodes to an empty page.
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return false, 0, nil
	case s.apiKey == "" && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden):
		return false, 0, fmt.Errorf("alienvault: status %d without an API key (set external_harvester.api_keys.alienvault)", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return false, 0, fmt.Errorf("alienvault: unexpected status %d", resp.StatusCode)
	}

	var data alienvaultResponse
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return false, 0, err
	}
	for _, record := range data.URLList {
		if record.URL != "" {
			emit(ctx, results, Result{Source: s.Name(), URL: record.URL})
		}
	}
	return data.HasNext && len(data.URLList) > 0, data.FullSize, nil
}
