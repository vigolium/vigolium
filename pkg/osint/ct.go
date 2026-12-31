package osint

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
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
	// certSpotterMaxPages bounds the anonymous paging; the free tier allows
	// only a handful of requests an hour.
	certSpotterMaxPages = 5
	crtShAttempts       = 3
	// crtShWhole is a row count below which a search is sure to be complete: the
	// site stops reading at 10,000 log entries, which leaves over 5,000 rows.
	crtShWhole = 4000
)

type ctClient struct {
	http           *http.Client
	crtShURL       string
	certSpotterURL string
	retryWait      time.Duration
	// crtShMu keeps crt.sh requests one at a time: it refuses parallel ones.
	crtShMu sync.Mutex
	// crtShFailing is set while its last search failed after every attempt. The
	// next one then waits less: a batch would otherwise sit out the same outage
	// once per domain.
	crtShFailing bool
}

func newCTClient(c *http.Client) *ctClient {
	return &ctClient{
		http:           c,
		crtShURL:       "https://crt.sh/",
		certSpotterURL: "https://api.certspotter.com/v1/issuances",
		retryWait:      2 * time.Second,
	}
}

type crtShRow struct {
	ID         int64  `json:"id"`
	Issuer     string `json:"issuer_name"`
	NotBefore  string `json:"not_before"`
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
}

// crtShSearch runs one crt.sh JSON search when its turn comes.
func (c *ctClient) crtShSearch(ctx context.Context, q url.Values) ([]crtShRow, error) {
	c.crtShMu.Lock()
	defer c.crtShMu.Unlock()
	return c.crtShQuery(ctx, q)
}

// crtShQuery is crtShSearch for a caller that holds crtShMu. The site sheds load
// with 502s that clear within seconds, so server errors are retried.
func (c *ctClient) crtShQuery(ctx context.Context, q url.Values) ([]crtShRow, error) {
	attempts := crtShAttempts
	if c.crtShFailing {
		attempts--
	}
	var rows []crtShRow
	err := getJSONRetry(ctx, c.http, c.crtShURL+"?"+q.Encode(), nil, &rows,
		retryPolicy{attempts: attempts, limitWait: 5 * c.retryWait, errorWait: c.retryWait})
	c.crtShFailing = err != nil
	return rows, err
}

// crtSh lists the certificate names under domain within maxTime, which starts
// when the other domains' turns are over.
func (c *ctClient) crtSh(ctx context.Context, domain string, maxTime time.Duration, emit func(string)) error {
	c.crtShMu.Lock()
	defer c.crtShMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()
	search := func(q url.Values) (int, error) {
		q.Set("q", "%."+domain)
		q.Set("output", "json")
		rows, err := c.crtShQuery(ctx, q)
		for _, r := range rows {
			for name := range strings.SplitSeq(r.NameValue, "\n") {
				emit(name)
			}
		}
		return len(rows), err
	}
	// For a domain with many certificates the search stops at old ones, or fails
	// altogether, so the unexpired ones are then asked for as well.
	n, err := search(url.Values{})
	if err == nil && n < crtShWhole {
		return nil
	}
	_, errCurrent := search(url.Values{"exclude": {"expired"}, "deduplicate": {"Y"}})
	return errors.Join(err, errCurrent)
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
