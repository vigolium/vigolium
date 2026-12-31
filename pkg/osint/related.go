package osint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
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

// How sure Related is that a domain has the same owner.
const (
	GradeConfirmed = "confirmed" // two or more strong signals
	GradeLikely    = "likely"    // one strong signal, or two supporting ones
	GradePossible  = "possible"  // one supporting signal
	GradeLapsed    = "lapsed"    // the domain has no nameservers
)

// Grades are the grades, best first.
var Grades = []string{GradeConfirmed, GradeLikely, GradePossible, GradeLapsed}

// Evidence tokens. The first four are strong: only the owner can make them so.
const (
	evRegistrant  = "registrant"   // the same registrant company
	evOwnedNS     = "owned-ns"     // a nameserver under the queried domain
	evOwnedMX     = "owned-mx"     // a mail server under the queried domain
	evSharedToken = "shared-token" // the same vendor verification token
	evOrgCert     = "org-cert"     // a certificate issued to the company
	evSharedCert  = "shared-cert"  // a certificate naming both domains
	evSharedNS    = "shared-ns"    // the identical nameserver set
	evSPFInclude  = "spf-include"  // its SPF record names the queried domain
	evWhois       = "whois"        // reverse WHOIS
	evTag         = "tag:"         // followed by the shared analytics or ad id
)

// RelatedDomain is another registrable domain that may belong to the same
// owner. It is a lead, not a scope: a shared certificate or tag also happens
// between customers of one agency or host.
type RelatedDomain struct {
	Domain   string   `json:"domain"`
	Query    string   `json:"query"`
	Grade    string   `json:"grade"`
	Evidence []string `json:"evidence"`
	Sources  []string `json:"sources"`
	// Hosts are the names the sources reported under the domain.
	Hosts      []string `json:"hosts"`
	Registrar  string   `json:"registrar,omitempty"`
	Registrant string   `json:"registrant,omitempty"`
}

// RelatedOptions configures Related.
type RelatedOptions struct {
	Sources []string
	// Names are company names to search certificates for, in place of the ones
	// read from the domain's certificates.
	Names []string
	// NoVerify skips the DNS and registration checks behind most evidence.
	NoVerify bool
	// Max is how many domains are checked (default 200). The rest are graded on
	// what the sources said.
	Max int
}

// RelatedResult is Related's outcome.
type RelatedResult struct {
	Result[RelatedDomain]
	// Names are the company names whose certificates were searched; SimilarNames
	// are other registered names worth trying, unrelated companies included.
	Names        []string
	SimilarNames []string
}

// RelatedClient answers Related. The URLs are overridable for tests.
type RelatedClient struct {
	ct         *ctClient
	doh        *dohClient
	rdap       *rdapClient
	pages      *PageFetcher
	http       *http.Client
	viewdnsKey string
	companies  memo[companyFacts]

	viewdnsAPIURL, viewdnsURL, builtwithURL, gleifURL string
}

// NewRelatedClient returns a client for the public services.
func NewRelatedClient(client *http.Client, pages *PageFetcher) *RelatedClient {
	return &RelatedClient{
		ct: newCTClient(client), doh: newDoHClient(client), rdap: newRDAPClient(client), pages: pages, http: client,
		viewdnsKey:    os.Getenv(ViewDNSKeyEnv),
		viewdnsAPIURL: "https://api.viewdns.info/reversewhois/",
		viewdnsURL:    "https://viewdns.info/reversewhois/",
		builtwithURL:  "https://builtwith.com/relationships/",
		gleifURL:      gleifURL,
	}
}

// relatedCollector gathers domains from concurrent sources.
type relatedCollector struct {
	mu           sync.Mutex
	byKey        map[string]*RelatedDomain
	names        []string
	similarNames []string
}

func (c *relatedCollector) add(query, source, name, evidence string) {
	host := normalizeHost(name)
	apex := registrable(host)
	if apex == "" || apex == registrable(normalizeHost(query)) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := query + "\x00" + apex
	r := c.byKey[key]
	if r == nil {
		r = &RelatedDomain{Domain: apex, Query: query, Evidence: []string{}, Hosts: []string{}}
		c.byKey[key] = r
	}
	r.Sources = addUnique(r.Sources, source)
	r.Evidence = addUnique(r.Evidence, evidence)
	r.Hosts = addUnique(r.Hosts, host)
}

func (c *relatedCollector) addNames(names []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range names {
		c.names = addUnique(c.names, n)
	}
}

// registrable reduces a hostname to its registrable domain, or "" when it has
// none.
func registrable(host string) string {
	// Without a listed suffix ("host.internal") it is not a public domain.
	if suffix, icann := publicsuffix.PublicSuffix(host); !icann && !strings.Contains(suffix, ".") {
		return ""
	}
	apex, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return apex
}

// Related finds domains connected to each query, a domain, an organization name
// (not for builtwith; whois also takes a registrant email) or a tracking id
// (builtwith only), then checks each in DNS and RDAP and grades it.
func (c *RelatedClient) Related(ctx context.Context, queries []string, o RelatedOptions) (*RelatedResult, error) {
	selected, err := pick(RelatedSources, o.Sources)
	if err != nil {
		return nil, err
	}
	if o.Max <= 0 {
		o.Max = 200
	}
	col := &relatedCollector{byKey: map[string]*RelatedDomain{}}
	var tasks []task
	for _, q := range queries {
		isDomain := registrable(normalizeHost(q)) != ""
		for _, s := range selected {
			if isTag := tagPattern.MatchString(q); (s == "builtwith") != isTag && (isTag || !isDomain) {
				continue
			}
			tasks = append(tasks, task{s, q, func(ctx context.Context) error {
				switch s {
				case "certs":
					return c.certs(ctx, q, isDomain, o.Names, col)
				case "whois":
					return c.reverseWhois(ctx, q, func(n string) { col.add(q, s, n, evWhois) })
				default:
					return c.builtwith(ctx, q, func(name, tag string) {
						if tag != "" {
							tag = evTag + tag
						}
						col.add(q, s, name, tag)
					})
				}
			}})
		}
	}
	if len(tasks) == 0 {
		return nil, fmt.Errorf("none of the selected sources can look this up: builtwith takes domains and tracking ids, the others domains and organization names")
	}
	redact := newRedactor(map[string][]string{"viewdns": {c.viewdnsKey}})
	errs := runTasks(ctx, taskLimit, tasks, redact)

	items := make([]*RelatedDomain, 0, len(col.byKey))
	for _, r := range col.byKey {
		items = append(items, r)
	}
	slices.SortFunc(items, func(a, b *RelatedDomain) int {
		// The best supported first, so that Max cuts the weakest.
		if d := len(b.Evidence) - len(a.Evidence); d != 0 {
			return d
		}
		return strings.Compare(a.Query+"\x00"+a.Domain, b.Query+"\x00"+b.Domain)
	})
	var lapsed map[string]bool
	if !o.NoVerify {
		var verr []SourceError
		lapsed, verr = c.verify(ctx, items[:min(len(items), o.Max)], col.names)
		errs = append(errs, verr...)
	}
	res := &RelatedResult{Names: col.names, SimilarNames: col.similarNames}
	res.Items = make([]RelatedDomain, 0, len(items))
	for _, r := range items {
		r.Grade = grade(r.Evidence, lapsed[r.Domain])
		slices.Sort(r.Sources)
		slices.Sort(r.Evidence)
		slices.Sort(r.Hosts)
		res.Items = append(res.Items, *r)
	}
	slices.SortStableFunc(res.Items, func(a, b RelatedDomain) int {
		if d := strings.Compare(a.Query, b.Query); d != 0 {
			return d
		}
		if d := slices.Index(Grades, a.Grade) - slices.Index(Grades, b.Grade); d != 0 {
			return d
		}
		return strings.Compare(a.Domain, b.Domain)
	})
	res.Sources, res.Errors = taskSources(tasks), errs
	return res, nil
}

// certs searches the certificate logs: names sharing a certificate with the
// domain, and certificates issued to its company.
func (c *RelatedClient) certs(ctx context.Context, query string, isDomain bool, names []string, col *relatedCollector) error {
	var errs []error
	if isDomain {
		errs = append(errs, c.ct.certSpotter(ctx, normalizeHost(query), func(n string) { col.add(query, "certs", n, evSharedCert) }))
		if len(names) == 0 {
			found, err := c.ct.legalNames(ctx, registrable(normalizeHost(query)))
			names = found
			errs = append(errs, err)
		}
	} else {
		names = append([]string{query}, names...)
	}
	col.addNames(names)
	for _, n := range names {
		found := c.companies.get(n, func() companyFacts { return c.company(ctx, n) })
		errs = append(errs, found.err)
		for _, h := range found.hosts {
			col.add(query, "certs", h, evOrgCert)
		}
		col.mu.Lock()
		for _, s := range found.similar {
			if !slices.Contains(names, s) {
				col.similarNames = addUnique(col.similarNames, s)
			}
		}
		col.mu.Unlock()
	}
	return errors.Join(errs...)
}

// companyFacts is what is looked up once per company name, however many of the
// queried domains are its.
type companyFacts struct {
	hosts   []string // on certificates issued to it
	similar []string
	err     error
}

func (c *RelatedClient) company(ctx context.Context, name string) companyFacts {
	var f companyFacts
	rows, err := c.ct.crtShSearch(ctx, url.Values{"O": {name}, "output": {"json"}})
	for _, r := range rows {
		f.hosts = append(f.hosts, r.CommonName)
	}
	f.err = err
	// Only suggestions: a failure costs nothing else.
	f.similar, _ = similarNames(ctx, c.http, c.gleifURL, name)
	return f
}

// siteFacts is what verify compares between two domains.
type siteFacts struct {
	ns, mx, tokens []string
	spf            string
	reg            *registration
	// lapsed: the domain has no nameservers.
	lapsed bool
}

// siteFacts returns what could be learned, with the DNS and RDAP failures apart.
func (c *RelatedClient) siteFacts(ctx context.Context, domain string) (f siteFacts, dnsErr, rdapErr error) {
	// A name under a hosting platform ("app.vercel.app") is not registered on its
	// own: it has no nameservers or registration, and that says nothing.
	if _, icann := publicsuffix.PublicSuffix(domain); !icann {
		return f, nil, nil
	}
	ns, err := c.doh.lookup(ctx, domain, "NS")
	if err != nil {
		return f, err, nil
	}
	if len(ns.Records) == 0 {
		f.lapsed = true
		return f, nil, nil
	}
	for _, n := range ns.Records {
		f.ns = append(f.ns, strings.ToLower(n))
	}
	slices.Sort(f.ns)

	var (
		wg            sync.WaitGroup
		mx, txt       dnsAnswer
		mxErr, txtErr error
	)
	wg.Go(func() { mx, mxErr = c.doh.lookup(ctx, domain, "MX") })
	wg.Go(func() { txt, txtErr = c.doh.lookup(ctx, domain, "TXT") })
	wg.Go(func() { f.reg, rdapErr = c.rdap.lookup(ctx, domain) })
	wg.Wait()
	f.mx = mxHosts(mx.Records)
	for _, r := range txt.Records {
		if isSPF(r) {
			f.spf = strings.ToLower(r)
		} else if saasVendor(r) != "" {
			f.tokens = append(f.tokens, r)
		}
	}
	return f, errors.Join(mxErr, txtErr), rdapErr
}

// verify adds the evidence DNS and the registries give for each domain, and
// reports which domains have lapsed.
func (c *RelatedClient) verify(ctx context.Context, items []*RelatedDomain, names []string) (map[string]bool, []SourceError) {
	apexOf := func(r *RelatedDomain) string { return registrable(normalizeHost(r.Query)) }
	facts := map[string]*siteFacts{}
	for _, r := range items {
		facts[r.Domain] = &siteFacts{}
		if q := apexOf(r); q != "" {
			facts[q] = &siteFacts{}
		}
	}
	var (
		mu    sync.Mutex
		errs  []SourceError
		tasks []task
	)
	fail := func(source, domain string, err error) {
		if err != nil {
			mu.Lock()
			defer mu.Unlock()
			errs = append(errs, SourceError{Source: source, Query: domain, Error: newRedactor(nil).text(err.Error())})
		}
	}
	for domain, f := range facts {
		tasks = append(tasks, task{"verify", domain, func(ctx context.Context) error {
			var dnsErr, rdapErr error
			*f, dnsErr, rdapErr = c.siteFacts(ctx, domain)
			fail("doh", domain, dnsErr)
			fail("rdap", domain, rdapErr)
			return nil
		}})
	}
	// Only a cancelled run leaves tasks undone, and its context says so.
	runTasks(ctx, taskLimit, tasks, newRedactor(nil))
	sortErrors(errs)

	lapsed := map[string]bool{}
	for _, r := range items {
		f, q, base := facts[r.Domain], apexOf(r), siteFacts{}
		if q != "" {
			base = *facts[q]
		}
		lapsed[r.Domain] = f.lapsed
		for _, e := range compareSites(q, base, *f, names) {
			r.Evidence = addUnique(r.Evidence, e)
		}
		if f.reg != nil {
			r.Registrar, r.Registrant = f.reg.Registrar, f.reg.Registrant
		}
	}
	return lapsed, errs
}

// compareSites lists the evidence that a domain with facts f belongs to the
// owner of query, whose facts are base. query is "" for an organization.
func compareSites(query string, base, f siteFacts, names []string) []string {
	var ev []string
	if f.reg != nil && f.reg.Registrant != "" {
		owner := companyKey(f.reg.Registrant)
		same := func(n string) bool { return companyKey(n) == owner }
		if slices.ContainsFunc(names, same) || (base.reg != nil && base.reg.Registrant != "" && same(base.reg.Registrant)) {
			ev = append(ev, evRegistrant)
		}
	}
	if query == "" {
		return ev
	}
	under := func(h string) bool { return underDomain(h, query) }
	if slices.ContainsFunc(f.ns, under) {
		ev = append(ev, evOwnedNS)
	} else if len(f.ns) > 0 && slices.Equal(f.ns, base.ns) {
		ev = append(ev, evSharedNS)
	}
	if slices.ContainsFunc(f.mx, under) {
		ev = append(ev, evOwnedMX)
	}
	if slices.ContainsFunc(f.tokens, func(t string) bool { return slices.Contains(base.tokens, t) }) {
		ev = append(ev, evSharedToken)
	}
	for _, term := range strings.Fields(f.spf) {
		_, arg, ok := strings.Cut(term, ":")
		if !ok {
			_, arg, _ = strings.Cut(term, "=")
		}
		if under(arg) {
			ev = append(ev, evSPFInclude)
			break
		}
	}
	return ev
}

func grade(evidence []string, lapsed bool) string {
	strong, supporting := 0, 0
	tag := false
	for _, e := range evidence {
		switch {
		case e == evRegistrant, e == evOwnedNS, e == evOwnedMX, e == evSharedToken:
			strong++
		case strings.HasPrefix(e, evTag):
			tag = true // several tags of one page are one signal
		default:
			supporting++
		}
	}
	if tag {
		supporting++
	}
	switch {
	case lapsed:
		return GradeLapsed
	case strong >= 2:
		return GradeConfirmed
	case strong == 1, supporting >= 2:
		return GradeLikely
	}
	return GradePossible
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

// tagPattern matches the tracking identifiers BuiltWith has pages for: Google
// Analytics, Tag Manager, Ads and AdSense, New Relic, Optimizely, Marketo and
// Facebook. A company name such as "ACME-1" does not match.
var tagPattern = regexp.MustCompile(`(?i)^(UA-\d{4,}(-\d+)?|(G|GT|GTM|AW|DC|OP|NR|MK|FB)-[A-Z0-9-]*\d[A-Z0-9-]*|(CA-)?PUB-\d{10,})$`)

// builtwith reads the relationship page of a domain, the domains that have
// carried the same analytics, tag-manager or ad identifiers, or the page of one
// identifier. BuiltWith already crawled them, so the target itself is never
// fetched.
func (c *RelatedClient) builtwith(ctx context.Context, query string, emit func(name, evidence string)) error {
	page, marker := url.PathEscape(normalizeHost(query)), "Website Relationship Profile"
	isTag := tagPattern.MatchString(query)
	if isTag {
		page, marker = "tag/"+url.PathEscape(strings.ToUpper(query)), "Connected Domains"
	}
	body, err := c.pages.Get(ctx, c.builtwithURL+page, func(s string) bool { return strings.Contains(s, marker) })
	if err != nil {
		return err
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	if err != nil {
		return err
	}
	if isTag {
		doc.Find(`table td a[href^="/relationships/"]`).Each(func(_ int, a *goquery.Selection) {
			emit(strings.TrimSpace(a.Text()), strings.ToUpper(query))
		})
		return nil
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

func jsonDocument(s string) bool { return json.Valid([]byte(s)) }
