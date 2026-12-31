package harvester

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	alienvaultBaseURL = "https://otx.alienvault.com/api/v1/indicators"
	// alienvaultPageSize is OTX's maximum; without a limit it sends 10 a page.
	alienvaultPageSize = 500
)

type alienvaultResponse struct {
	URLList []alienvaultURL `json:"url_list"`
	HasNext bool            `json:"has_next"`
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
	results := make(chan Result)

	go func() {
		defer close(results)

		page := 1
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			apiURL := fmt.Sprintf("%s/%s/%s/url_list?limit=%d&page=%d", s.baseURL, otxKind(domain), domain, alienvaultPageSize, page)

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
			if err != nil {
				results <- Result{Source: s.Name(), Error: err}
				return
			}

			if s.apiKey != "" {
				req.Header.Set("X-OTX-API-KEY", s.apiKey)
			}

			resp, err := getRetry(s.client, req)
			if err != nil {
				results <- Result{Source: s.Name(), Error: err}
				return
			}
			// OTX answers 404 for a domain it has never seen. Any other status
			// has to be an error here: its JSON body decodes to an empty page.
			if resp.StatusCode == http.StatusNotFound {
				_ = resp.Body.Close()
				return
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				err := fmt.Errorf("alienvault: unexpected status %d", resp.StatusCode)
				if s.apiKey == "" && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
					err = fmt.Errorf("alienvault: status %d without an API key (set external_harvester.api_keys.alienvault)", resp.StatusCode)
				}
				results <- Result{Source: s.Name(), Error: err}
				return
			}

			var data alienvaultResponse
			if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
				_ = resp.Body.Close()
				results <- Result{Source: s.Name(), Error: err}
				return
			}
			_ = resp.Body.Close()

			for _, record := range data.URLList {
				if record.URL != "" {
					select {
					case <-ctx.Done():
						return
					case results <- Result{Source: s.Name(), URL: record.URL}:
					}
				}
			}

			if !data.HasNext || len(data.URLList) == 0 {
				break
			}
			page++
		}
	}()

	return results
}
