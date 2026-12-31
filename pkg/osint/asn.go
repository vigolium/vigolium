package osint

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/PuerkitoBio/goquery"
)

// NetworkSources are the sources Networks asks, by default all that can answer
// the kind of query given.
var NetworkSources = []string{"ripestat", "bgphe", "asnlookup", "ipinfo", "iptoasn"}

// Network is an address range, or an AS number an organization search returned
// (CIDR is then empty).
type Network struct {
	CIDR    string   `json:"cidr,omitempty"`
	ASN     string   `json:"asn,omitempty"`
	Org     string   `json:"org,omitempty"`
	Country string   `json:"country,omitempty"`
	Query   string   `json:"query"`
	Sources []string `json:"sources"`
}

// Value is the range, else the AS number.
func (n Network) Value() string {
	if n.CIDR != "" {
		return n.CIDR
	}
	return n.ASN
}

var asnPattern = regexp.MustCompile(`(?i)^AS\d{1,10}$`)

// NetworkClient answers Networks. The URLs are overridable so tests can stand in
// for the live services.
type NetworkClient struct {
	http  *http.Client
	pages *PageFetcher
	table *asnTable
	names memo[string] // AS number to holder

	ripestatURL, bgpheURL, asnlookupURL, ipinfoURL string
}

// NewNetworkClient returns a client for the public services.
func NewNetworkClient(client *http.Client, pages *PageFetcher) *NetworkClient {
	return &NetworkClient{
		http: client, pages: pages, table: newASNTable(client),
		ripestatURL:  "https://stat.ripe.net/data",
		bgpheURL:     "https://bgp.he.net",
		asnlookupURL: "https://asnlookup.com",
		ipinfoURL:    "https://ipinfo.io",
	}
}

// Networks finds the ranges behind each query: every prefix an AS number
// announces, the announced prefix and owner of an address or range, or the AS
// numbers and prefixes registered under an organization name or domain.
func (c *NetworkClient) Networks(ctx context.Context, queries, sources []string) (*Result[Network], error) {
	selected, err := pick(NetworkSources, sources)
	if err != nil {
		return nil, err
	}
	col := &networkCollector{byKey: map[string]*Network{}}
	var tasks []task
	for _, q := range queries {
		var by map[string]func(context.Context, string, func(Network)) error
		norm := strings.TrimSpace(q)
		if asnPattern.MatchString(norm) {
			norm = strings.ToUpper(norm)
			by = map[string]func(context.Context, string, func(Network)) error{
				"ripestat": c.ripestatASN, "bgphe": c.bgpheASN, "asnlookup": c.asnlookup,
			}
		} else if ip, ok := queryAddr(norm); ok {
			norm = ip
			by = map[string]func(context.Context, string, func(Network)) error{
				"ripestat": c.ripestatIP, "ipinfo": c.ipinfo,
			}
		} else {
			by = map[string]func(context.Context, string, func(Network)) error{
				"bgphe": c.bgpheSearch, "iptoasn": c.table.search,
			}
		}
		asked := false
		for _, s := range selected {
			if fn := by[s]; fn != nil {
				asked = true
				tasks = append(tasks, task{s, q, func(ctx context.Context) error {
					return fn(ctx, norm, func(n Network) { col.add(q, s, n) })
				}})
			}
		}
		if !asked {
			return nil, fmt.Errorf("none of the selected sources can look up %q", q)
		}
	}
	errs := runTasks(ctx, taskLimit, tasks, newRedactor(nil))
	return &Result[Network]{Items: col.result(), Sources: taskSources(tasks), Errors: errs}, nil
}

func queryAddr(s string) (string, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String(), true
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().String(), true
	}
	return "", false
}

type networkCollector struct {
	mu    sync.Mutex
	byKey map[string]*Network
}

func (c *networkCollector) add(query, source string, n Network) {
	if n.CIDR != "" {
		p, err := netip.ParsePrefix(n.CIDR)
		// A default route or a page's stray "1.2.3.4/0" is not an allocation.
		if err != nil || p.Bits() == 0 {
			return
		}
		n.CIDR = p.Masked().String()
	}
	if n.Value() == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := query + "\x00" + n.Value()
	have := c.byKey[key]
	if have == nil {
		n.Query = query
		n.Sources = []string{source}
		c.byKey[key] = &n
		return
	}
	have.Sources = addUnique(have.Sources, source)
	for _, f := range []struct {
		dst *string
		src string
	}{{&have.ASN, n.ASN}, {&have.Org, n.Org}, {&have.Country, n.Country}} {
		if *f.dst == "" {
			*f.dst = f.src
		}
	}
}

func (c *networkCollector) result() []Network {
	out := make([]Network, 0, len(c.byKey))
	for _, n := range c.byKey {
		slices.Sort(n.Sources)
		out = append(out, *n)
	}
	slices.SortFunc(out, func(a, b Network) int {
		if d := strings.Compare(a.Query, b.Query); d != 0 {
			return d
		}
		pa, errA := netip.ParsePrefix(a.CIDR)
		pb, errB := netip.ParsePrefix(b.CIDR)
		if errA == nil && errB == nil {
			if d := pa.Addr().Compare(pb.Addr()); d != 0 {
				return d
			}
			return pa.Bits() - pb.Bits()
		}
		return strings.Compare(a.Value(), b.Value())
	})
	return out
}

func (c *NetworkClient) ripestat(ctx context.Context, call, resource string, data any) error {
	out := struct {
		Data any `json:"data"`
	}{data}
	return getJSON(ctx, c.http, fmt.Sprintf("%s/%s/data.json?resource=%s", c.ripestatURL, call, url.QueryEscape(resource)), nil, &out)
}

// holder names an AS. Failure only costs the name.
func (c *NetworkClient) holder(ctx context.Context, asn string) string {
	return c.names.get(asn, func() string {
		var d struct {
			Holder string `json:"holder"`
		}
		_ = c.ripestat(ctx, "as-overview", asn, &d)
		return d.Holder
	})
}

func (c *NetworkClient) ripestatASN(ctx context.Context, asn string, emit func(Network)) error {
	var d struct {
		Prefixes []struct {
			Prefix string `json:"prefix"`
		} `json:"prefixes"`
	}
	var org string
	var wg sync.WaitGroup
	wg.Go(func() { org = c.holder(ctx, asn) })
	err := c.ripestat(ctx, "announced-prefixes", asn, &d)
	wg.Wait()
	if err != nil {
		return err
	}
	for _, p := range d.Prefixes {
		emit(Network{CIDR: p.Prefix, ASN: asn, Org: org})
	}
	return nil
}

func (c *NetworkClient) ripestatIP(ctx context.Context, ip string, emit func(Network)) error {
	var d struct {
		ASNs   []json.RawMessage `json:"asns"`
		Prefix string            `json:"prefix"`
	}
	if err := c.ripestat(ctx, "network-info", ip, &d); err != nil {
		return err
	}
	n := Network{CIDR: d.Prefix}
	if len(d.ASNs) > 0 {
		n.ASN = "AS" + strings.Trim(string(d.ASNs[0]), `"`)
		n.Org = c.holder(ctx, n.ASN)
	}
	emit(n)
	return nil
}

func (c *NetworkClient) ipinfo(ctx context.Context, ip string, emit func(Network)) error {
	var d struct {
		Org     string `json:"org"`
		Country string `json:"country"`
	}
	if err := getJSON(ctx, c.http, c.ipinfoURL+"/"+url.PathEscape(ip)+"/json", nil, &d); err != nil {
		return err
	}
	// "AS13335 Cloudflare, Inc."
	asn, org, _ := strings.Cut(d.Org, " ")
	if asnPattern.MatchString(asn) {
		emit(Network{ASN: asn, Org: org, Country: d.Country})
	}
	return nil
}

func (c *NetworkClient) asnlookup(ctx context.Context, asn string, emit func(Network)) error {
	body, err := c.pages.Get(ctx, c.asnlookupURL+"/api/lookup?asn="+asn, jsonDocument)
	if err != nil {
		return err
	}
	for _, p := range prefixesIn(body) {
		emit(Network{CIDR: p, ASN: asn})
	}
	return nil
}

// bgp.he.net wraps every page, including its search, in this title suffix.
func bgphePage(s string) bool {
	return strings.Contains(s, "bgp.he.net") && strings.Contains(s, "Hurricane Electric") && strings.Contains(s, "<table")
}

func (c *NetworkClient) bgpheASN(ctx context.Context, asn string, emit func(Network)) error {
	body, err := c.pages.Get(ctx, c.bgpheURL+"/"+asn, bgphePage)
	if err != nil {
		return err
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return err
	}
	// The AS's own prefixes. The page also lists peers' addresses, which belong
	// to someone else.
	doc.Find("#table_prefixes4 tbody tr, #table_prefixes6 tbody tr").Each(func(_ int, tr *goquery.Selection) {
		td := tr.Find("td")
		emit(Network{CIDR: strings.TrimSpace(td.Eq(0).Find("a").First().Text()), ASN: asn, Org: cellText(td.Eq(1)), Country: flagCountry(tr)})
	})
	return nil
}

func (c *NetworkClient) bgpheSearch(ctx context.Context, query string, emit func(Network)) error {
	u := c.bgpheURL + "/search?" + url.Values{"search[search]": {query}, "commit": {"Search"}}.Encode()
	body, err := c.pages.Get(ctx, u, func(s string) bool {
		return bgphePage(s) || strings.Contains(s, "did not return any results")
	})
	if err != nil {
		return err
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return err
	}
	doc.Find("table tbody tr").Each(func(_ int, tr *goquery.Selection) {
		td := tr.Find("td")
		value := strings.TrimSpace(td.Eq(0).Text())
		n := Network{Org: cellText(td.Last()), Country: flagCountry(tr)}
		if asnPattern.MatchString(value) {
			n.ASN = strings.ToUpper(value)
		} else {
			// Anything but a prefix is dropped by the collector.
			n.CIDR = value
		}
		emit(n)
	})
	return nil
}

func cellText(s *goquery.Selection) string { return strings.Join(strings.Fields(s.Text()), " ") }

func flagCountry(tr *goquery.Selection) string {
	return strings.TrimSpace(tr.Find(".flag img[title]").First().AttrOr("title", ""))
}

var prefixPattern = regexp.MustCompile(`[0-9a-fA-F:.]+/\d{1,3}`)

func prefixesIn(s string) []string {
	var out []string
	for _, m := range prefixPattern.FindAllString(s, -1) {
		if _, err := netip.ParsePrefix(m); err == nil {
			out = append(out, m)
		}
	}
	return out
}
