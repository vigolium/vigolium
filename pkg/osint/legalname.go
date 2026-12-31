package osint

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// maxNameCerts bounds the certificates downloaded to find a company name: each
// can take crt.sh half a minute.
const maxNameCerts = 3

// Issuers whose certificates carry no company name.
var domainOnlyIssuers = []string{
	"let's encrypt", "o=amazon", "google trust services", "cloudflare", "zerossl", "buypass", "encryption everywhere",
	"domain validation", " dv ", "cpanel", "gts ca", "rapidssl", "positivessl", "geotrust tls", "alphassl",
}

// Issuers that check the company.
var companyIssuers = []string{"extended validation", "organization validation", " ev ", " ov ", "verified mark"}

// Companies whose certificates cover their customers' domains.
var hostingOrgs = []string{
	"cloudflare", "fastly", "akamai", "amazon", "incapsula", "imperva", "sucuri", "google", "microsoft", "github",
	"stackpath", "cdnetworks", "edgecast", "edgio", "limelight", "shopify", "automattic", "squarespace", "wix.com",
	"godaddy", "heroku", "salesforce", "zendesk", "hubspot", "netlify", "vercel", "digicert",
}

// issuerRank orders certificates by how likely they carry the company name: 2
// likely, 1 possible, 0 no.
func issuerRank(issuer string) int {
	s := " " + strings.ToLower(issuer) + " "
	contains := func(w string) bool { return strings.Contains(s, w) }
	switch {
	case slices.ContainsFunc(companyIssuers, contains):
		return 2
	case slices.ContainsFunc(domainOnlyIssuers, contains):
		return 0
	}
	return 1
}

// isHostingOrg reports whether org is a hosting company rather than the owner
// of domain.
func isHostingOrg(org, domain string) bool {
	low := strings.ToLower(org)
	label, _, _ := strings.Cut(domain, ".")
	return !strings.Contains(low, label) && slices.ContainsFunc(hostingOrgs, func(h string) bool { return strings.Contains(low, h) })
}

// legalNames finds the company names on a domain's certificates.
func (c *ctClient) legalNames(ctx context.Context, domain string) ([]string, error) {
	base := url.Values{"q": {domain}, "output": {"json"}}
	current := url.Values{"q": {domain}, "output": {"json"}, "exclude": {"expired"}, "deduplicate": {"Y"}}
	var errs []error
	for _, q := range []url.Values{current, base} {
		rows, err := c.crtShSearch(ctx, q)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		slices.SortStableFunc(rows, func(a, b crtShRow) int {
			if d := issuerRank(b.Issuer) - issuerRank(a.Issuer); d != 0 {
				return d
			}
			return strings.Compare(b.NotBefore, a.NotBefore)
		})
		var names []string
		downloaded := 0
		seen := map[string]bool{}
		for _, r := range rows {
			if issuerRank(r.Issuer) == 0 || downloaded == maxNameCerts {
				break
			}
			// Certificates of one issuer repeat the name.
			if seen[r.Issuer] {
				continue
			}
			seen[r.Issuer] = true
			downloaded++
			org, err := c.subjectOrg(ctx, r.ID)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if org != "" && !isHostingOrg(org, domain) {
				names = addUnique(names, org)
			}
		}
		if len(names) > 0 {
			return names, nil
		}
	}
	return nil, errors.Join(errs...)
}

// subjectOrg downloads one certificate and reads its organization.
func (c *ctClient) subjectOrg(ctx context.Context, id int64) (string, error) {
	c.crtShMu.Lock()
	defer c.crtShMu.Unlock()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s?d=%d", c.crtShURL, id), nil)
	if err != nil {
		return "", err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", statusError{req.URL.Host, resp.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if block, _ := pem.Decode(raw); block != nil {
		raw = block.Bytes
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return "", fmt.Errorf("certificate %d: %w", id, err)
	}
	if len(cert.Subject.Organization) == 0 {
		return "", nil
	}
	return strings.TrimSpace(cert.Subject.Organization[0]), nil
}

const gleifURL = "https://api.gleif.org/api/v1/lei-records"

// similarNames lists registered company names like name, for the user to choose
// from: unrelated companies match too.
func similarNames(ctx context.Context, client *http.Client, api, name string) ([]string, error) {
	var d struct {
		Data []struct {
			Attributes struct {
				Entity struct {
					LegalName struct {
						Name string `json:"name"`
					} `json:"legalName"`
				} `json:"entity"`
			} `json:"attributes"`
		} `json:"data"`
	}
	q := url.Values{"filter[entity.legalName]": {companyKey(name)}, "page[size]": {"20"}}
	if err := getJSON(ctx, client, api+"?"+q.Encode(), nil, &d); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range d.Data {
		if n := r.Attributes.Entity.LegalName.Name; !strings.EqualFold(n, name) {
			out = addUnique(out, n)
		}
	}
	return out, nil
}

// companyKey reduces a company name to the part that identifies it, so that
// "Example, Inc." and "Example Inc" compare equal.
func companyKey(name string) string {
	words := strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return strings.ContainsRune(" ,.\"'()", r)
	})
	for len(words) > 1 && slices.Contains([]string{
		"inc", "incorporated", "corp", "corporation", "co", "company", "llc", "ltd", "limited", "plc", "gmbh", "ag", "sa", "bv", "ab", "pty", "llp", "lp",
	}, words[len(words)-1]) {
		words = words[:len(words)-1]
	}
	return strings.Join(words, " ")
}
