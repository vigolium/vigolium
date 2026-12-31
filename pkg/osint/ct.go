package osint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The two certificate-log sources that need no key. subfinder has both, but its
// crt.sh source connects to the site's PostgreSQL port directly (past --proxy)
// and its Cert Spotter source refuses to run without a key.
const (
	sourceCRTSh       = "crtsh"
	sourceCertSpotter = "certspotter"
)

const (
	ctMaxBody = 64 << 20
	// certSpotterMaxPages bounds the anonymous paging; the free tier allows
	// only a handful of requests an hour.
	certSpotterMaxPages = 5
	crtShAttempts       = 3
)

type ctClient struct {
	http           *http.Client
	crtShURL       string
	certSpotterURL string
	retryWait      time.Duration
}

func newCTClient(c *http.Client) *ctClient {
	return &ctClient{
		http:           c,
		crtShURL:       "https://crt.sh/",
		certSpotterURL: "https://api.certspotter.com/v1/issuances",
		retryWait:      2 * time.Second,
	}
}

type statusError struct {
	host string
	code int
}

func (e statusError) Error() string { return fmt.Sprintf("%s answered HTTP %d", e.host, e.code) }

// getJSON fetches rawURL with the given headers and decodes a 200 answer.
func getJSON(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return statusError{req.URL.Host, resp.StatusCode}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, ctMaxBody)).Decode(out)
}

type crtShRow struct {
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
}

// crtShSearch runs one crt.sh JSON search. The site sheds load with 502s that
// clear within seconds, so server errors are retried.
func (c *ctClient) crtShSearch(ctx context.Context, q url.Values) ([]crtShRow, error) {
	for attempt := 1; ; attempt++ {
		var rows []crtShRow
		err := getJSON(ctx, c.http, c.crtShURL+"?"+q.Encode(), nil, &rows)
		if err == nil {
			return rows, nil
		}
		var se statusError
		if attempt == crtShAttempts || !errors.As(err, &se) || se.code < 500 {
			return nil, err
		}
		if !sleep(ctx, time.Duration(attempt)*c.retryWait) {
			return nil, ctx.Err()
		}
	}
}

// crtSh lists the certificate names under domain.
func (c *ctClient) crtSh(ctx context.Context, domain string, emit func(string)) error {
	rows, err := c.crtShSearch(ctx, url.Values{"q": {"%." + domain}, "output": {"json"}})
	for _, r := range rows {
		for name := range strings.SplitSeq(r.NameValue, "\n") {
			emit(name)
		}
	}
	return err
}

// certSpotter reads Cert Spotter's anonymous issuance API.
func (c *ctClient) certSpotter(ctx context.Context, domain string, emit func(string)) error {
	after := ""
	for range certSpotterMaxPages {
		q := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names"}}
		if after != "" {
			q.Set("after", after)
		}
		var rows []struct {
			ID       string   `json:"id"`
			DNSNames []string `json:"dns_names"`
		}
		if err := getJSON(ctx, c.http, c.certSpotterURL+"?"+q.Encode(), nil, &rows); err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		for _, r := range rows {
			for _, n := range r.DNSNames {
				emit(n)
			}
		}
		next := rows[len(rows)-1].ID
		if next == "" || next == after {
			return nil
		}
		after = next
	}
	return nil
}
