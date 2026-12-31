package osint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/PuerkitoBio/goquery"
	"golang.org/x/net/publicsuffix"
)

// RelatedSources are the sources Related asks by default.
var RelatedSources = []string{"certs", "whois", "builtwith"}

// ViewDNSKeyEnv holds an optional ViewDNS.info API key. With it reverse WHOIS
// uses the API; without it, the site's page.
const ViewDNSKeyEnv = "VIEWDNS_API_KEY"

// viewdnsMaxPages bounds the API queries one lookup spends.
const viewdnsMaxPages = 10

// RelatedDomain is another domain that may belong to the same owner. It is a
// lead, not a scope: a shared certificate or tag also happens between customers
// of one agency or host.
type RelatedDomain struct {
	Domain  string   `json:"domain"`
	Query   string   `json:"query"`
	Sources []string `json:"sources"`
	// Evidence is what connects the two: tracking tags seen on both, or the
	// certificate names' origin.
	Evidence []string `json:"evidence"`
}

// RelatedClient answers Related. The URLs are overridable for tests.
type RelatedClient struct {
	ct         *ctClient
	pages      *PageFetcher
	http       *http.Client
	viewdnsKey string

	viewdnsAPIURL, viewdnsURL, builtwithURL string
}

// NewRelatedClient returns a client for the public services.
func NewRelatedClient(client *http.Client, pages *PageFetcher) *RelatedClient {
	return &RelatedClient{
		ct: newCTClient(client), pages: pages, http: client,
		viewdnsKey:    os.Getenv(ViewDNSKeyEnv),
		viewdnsAPIURL: "https://api.viewdns.info/reversewhois/",
		viewdnsURL:    "https://viewdns.info/reversewhois/",
		builtwithURL:  "https://builtwith.com/relationships/",
	}
}

// Related finds domains connected to each query, a domain or an organization
// name (builtwith only knows domains; whois also takes a registrant email).
func (c *RelatedClient) Related(ctx context.Context, queries, sources []string) (*Result[RelatedDomain], error) {
	selected, unknown := pick(RelatedSources, sources)
	if unknown != "" {
		return nil, fmt.Errorf("unknown source %q (want %s)", unknown, strings.Join(RelatedSources, ", "))
	}
	var (
		mu    sync.Mutex
		byKey = map[string]*RelatedDomain{}
		tasks []task
	)
	for _, q := range queries {
		isDomain := normalizeHost(q) != "" && strings.Contains(q, ".")
		for _, s := range selected {
			if s == "builtwith" && !isDomain {
				continue
			}
			emit := func(name, evidence string) {
				d := normalizeHost(name)
				if d == "" || !strings.Contains(d, ".") || (isDomain && sameSite(d, normalizeHost(q))) {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				key := q + "\x00" + d
				r := byKey[key]
				if r == nil {
					r = &RelatedDomain{Domain: d, Query: q, Evidence: []string{}}
					byKey[key] = r
				}
				r.Sources = addUnique(r.Sources, s)
				r.Evidence = addUnique(r.Evidence, evidence)
			}
			tasks = append(tasks, task{s, q, func(ctx context.Context) error {
				switch s {
				case "certs":
					if isDomain {
						return c.ct.certSpotter(ctx, normalizeHost(q), func(n string) { emit(n, "shared certificate") })
					}
					return c.ct.crtShOrg(ctx, q, func(n string) { emit(n, "certificate organization") })
				case "whois":
					return c.reverseWhois(ctx, q, func(n string) { emit(n, "whois") })
				default:
					return c.builtwith(ctx, normalizeHost(q), emit)
				}
			}})
		}
	}
	if len(tasks) == 0 {
		return nil, fmt.Errorf("none of the selected sources takes an organization name")
	}
	errs := runTasks(ctx, tasks, newRedactor(map[string][]string{"viewdns": {c.viewdnsKey}}))
	out := make([]RelatedDomain, 0, len(byKey))
	for _, r := range byKey {
		slices.Sort(r.Sources)
		slices.Sort(r.Evidence)
		out = append(out, *r)
	}
	slices.SortFunc(out, func(a, b RelatedDomain) int {
		return strings.Compare(a.Query+"\x00"+a.Domain, b.Query+"\x00"+b.Domain)
	})
	return &Result[RelatedDomain]{Items: out, Sources: taskSources(tasks), Errors: errs}, nil
}

// sameSite reports whether d is on the queried domain's own registrable domain,
// which `recon subs` covers.
func sameSite(d, query string) bool {
	apex, err := publicsuffix.EffectiveTLDPlusOne(query)
	if err != nil {
		apex = query
	}
	return d == apex || strings.HasSuffix(d, "."+apex)
}

func (c *RelatedClient) reverseWhois(ctx context.Context, query string, emit func(string)) error {
	if c.viewdnsKey != "" {
		for page := 1; page <= viewdnsMaxPages; page++ {
			var d struct {
				Response struct {
					TotalPages json.Number `json:"total_pages"`
					Matches    []struct {
						Domain string `json:"domain"`
					} `json:"matches"`
				} `json:"response"`
			}
			q := url.Values{"q": {query}, "apikey": {c.viewdnsKey}, "output": {"json"}, "page": {fmt.Sprint(page)}}
			if err := getJSON(ctx, c.http, c.viewdnsAPIURL+"?"+q.Encode(), nil, &d); err != nil {
				return err
			}
			for _, m := range d.Response.Matches {
				emit(m.Domain)
			}
			if total, err := d.Response.TotalPages.Int64(); err != nil || int64(page) >= total || len(d.Response.Matches) == 0 {
				break
			}
		}
		return nil
	}
	body, err := c.pages.Get(ctx, c.viewdnsURL+"?"+url.Values{"q": {query}}.Encode(), func(s string) bool {
		return strings.Contains(s, "Domain Name") || strings.Contains(s, "0 domains")
	})
	if err != nil {
		return fmt.Errorf("%w; a ViewDNS API key in %s avoids it", err, ViewDNSKeyEnv)
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return err
	}
	// Results are the table whose first column is headed "Domain Name".
	doc.Find("table").Each(func(_ int, t *goquery.Selection) {
		if t.Find("table").Length() > 0 || !strings.EqualFold(strings.TrimSpace(t.Find("tr").First().Find("td,th").First().Text()), "Domain Name") {
			return
		}
		t.Find("tr").Slice(1, goquery.ToEnd).Each(func(_ int, tr *goquery.Selection) {
			emit(strings.TrimSpace(tr.Find("td").First().Text()))
		})
	})
	return nil
}

// builtwith reads the domain's relationship page: the domains that have carried
// the same analytics, tag-manager or ad identifiers. BuiltWith already crawled
// them, so the target itself is never fetched.
func (c *RelatedClient) builtwith(ctx context.Context, domain string, emit func(name, evidence string)) error {
	body, err := c.pages.Get(ctx, c.builtwithURL+url.PathEscape(domain), func(s string) bool {
		return strings.Contains(s, "Website Relationship Profile")
	})
	if err != nil {
		return err
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return err
	}
	// Each related domain is a row "related-<domain>"; the next row nests the
	// table of identifiers the two share.
	doc.Find(`tr[id^="related-"]`).Each(func(_ int, tr *goquery.Selection) {
		name := strings.TrimPrefix(tr.AttrOr("id", ""), "related-")
		emit(name, "")
		tr.Next().Find(`a[href^="/relationships/tag/"]`).Each(func(_ int, a *goquery.Selection) {
			emit(name, strings.TrimSpace(a.Text()))
		})
	})
	return nil
}

// crtShOrg lists the common names of certificates issued to an organization.
func (c *ctClient) crtShOrg(ctx context.Context, org string, emit func(string)) error {
	rows, err := c.crtShSearch(ctx, url.Values{"O": {org}, "output": {"json"}})
	for _, r := range rows {
		emit(r.CommonName)
	}
	return err
}

func jsonDocument(s string) bool { return json.Valid([]byte(s)) }
