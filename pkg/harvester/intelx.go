package harvester

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sourcegraph/conc"
)

const (
	intelxMaxResults = 10000
	// intelxSearchSeconds is the server-side budget of one search.
	intelxSearchSeconds = 20
	intelxMaxPolls      = 50

	intelxTargetDomains = 1
	intelxTargetURLs    = 3
)

// Result statuses of the phonebook API.
const (
	intelxStatusResults    = 0
	intelxStatusDone       = 1
	intelxStatusNotFound   = 2
	intelxStatusNoneYet    = 3
	intelxMaxResponseBytes = 32 << 20
)

// IntelXSource collects URLs and hostnames from the Intelligence X phonebook.
// Ported from metabigor.
type IntelXSource struct {
	apiKey string
	client *http.Client
	// bases are tried in order until one accepts the key: paid keys live on the
	// first host, free ones on the second.
	bases    []string
	pollWait time.Duration

	mu   sync.Mutex
	base string // the one of bases in use, once known
}

// NewIntelXSource creates an Intelligence X harvester source. key is a bare API
// key or "<host>:<key>", the form subfinder stores, which pins the endpoint.
func NewIntelXSource(key, proxyURL string) *IntelXSource {
	bases := []string{"https://2.intelx.io", "https://free.intelx.io"}
	if host, k, ok := strings.Cut(key, ":"); ok {
		key = k
		// Only the service's own hosts: the key is sent to this address.
		if strings.HasSuffix(host, ".intelx.io") && !strings.ContainsAny(host, "/@?#") {
			bases = []string{"https://" + host}
		}
	}
	return &IntelXSource{apiKey: key, client: NewHTTPClient(60*time.Second, proxyURL), bases: bases, pollWait: time.Second}
}

func (s *IntelXSource) Name() string   { return "intelx" }
func (s *IntelXSource) NeedsKey() bool { return true }

// Run searches the phonebook for the domain.
func (s *IntelXSource) Run(ctx context.Context, domain string) <-chan Result {
	return stream(func(results chan<- Result) {
		base, err := s.pickBase(ctx)
		if err != nil {
			emit(ctx, results, Result{Source: s.Name(), Error: err})
			return
		}
		// URLs and hostnames are indexed separately and overlap only in part.
		var wg conc.WaitGroup
		for _, target := range []int{intelxTargetURLs, intelxTargetDomains} {
			wg.Go(func() {
				if err := s.search(ctx, base, domain, target, results); err != nil {
					emit(ctx, results, Result{Source: s.Name(), Error: err})
				}
			})
		}
		wg.Wait()
	})
}

func (s *IntelXSource) call(ctx context.Context, method, rawURL string, body, out any) error {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return err
	}
	req.Header.Set("x-key", s.apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("intelx: key rejected (status %d)", resp.StatusCode)
	case http.StatusPaymentRequired:
		return errors.New("intelx: out of credits (status 402)")
	default:
		return fmt.Errorf("intelx: unexpected status %d", resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, intelxMaxResponseBytes)).Decode(out)
}

// pickBase returns the host that accepts the key, asking once for all domains.
func (s *IntelXSource) pickBase(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.base != "" {
		return s.base, nil
	}
	var lastErr error
	for _, base := range s.bases {
		if lastErr = s.call(ctx, http.MethodGet, base+"/authenticate/info", nil, nil); lastErr == nil {
			s.base = base
			return base, nil
		}
	}
	return "", lastErr
}

// search starts one phonebook search and polls it until the set is complete.
func (s *IntelXSource) search(ctx context.Context, base, domain string, target int, results chan<- Result) error {
	var started struct {
		ID string `json:"id"`
	}
	if err := s.call(ctx, http.MethodPost, base+"/phonebook/search", map[string]any{
		"term": domain, "target": target, "maxresults": intelxMaxResults, "media": 0, "timeout": intelxSearchSeconds,
	}, &started); err != nil {
		return err
	}
	if started.ID == "" {
		return errors.New("intelx: the search was not accepted")
	}
	resultURL := fmt.Sprintf("%s/phonebook/search/result?id=%s&limit=%d", base, url.QueryEscape(started.ID), intelxMaxResults)
	for range intelxMaxPolls {
		var page struct {
			Status    int `json:"status"`
			Selectors []struct {
				Value string `json:"selectorvalue"`
			} `json:"selectors"`
		}
		if err := s.call(ctx, http.MethodGet, resultURL, nil, &page); err != nil {
			return err
		}
		for _, sel := range page.Selectors {
			u := sel.Value
			if !strings.Contains(u, "://") {
				u = "https://" + u
			}
			if minedURLInScope(u, domain) {
				emit(ctx, results, Result{Source: s.Name(), URL: u})
			}
		}
		switch page.Status {
		case intelxStatusDone, intelxStatusNotFound:
			return nil
		case intelxStatusResults, intelxStatusNoneYet:
		default:
			return fmt.Errorf("intelx: unknown search status %d", page.Status)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.pollWait):
		}
	}
	return errors.New("intelx: the search did not finish; results are partial")
}
