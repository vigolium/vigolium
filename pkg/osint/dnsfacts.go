package osint

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"golang.org/x/net/publicsuffix"
)

// DNSFact is something a domain's DNS says about its mail and its vendors.
type DNSFact struct {
	Domain string `json:"domain"`
	// Type is email, spf, spf-dead-include, mail, dkim, caa or saas.
	Type   string `json:"type"`
	Value  string `json:"value"`
	Detail string `json:"detail,omitempty"`
	Record string `json:"record,omitempty"`
}

// DNSFactTypes are the values of DNSFact.Type.
var DNSFactTypes = []string{"email", "spf", "spf-dead-include", "mail", "dkim", "caa", "saas"}

// Email verdicts.
const (
	emailNoMail         = "no-mail"
	emailSpoofable      = "spoofable"
	emailSubdomainsOnly = "subdomains-spoofable"
	emailProtected      = "protected"
)

// spfLookupLimit is RFC 7208's: a record needing more is a permanent error.
const spfLookupLimit = 10

// mailVendors maps the end of an MX host to who runs it.
var mailVendors = []struct{ suffix, vendor string }{
	{"google.com", "google-workspace"},
	{"googlemail.com", "google-workspace"},
	{"mail.protection.outlook.com", "microsoft-365"},
	{"mx.microsoft", "microsoft-365"},
	{"pphosted.com", "proofpoint"},
	{"ppe-hosted.com", "proofpoint"},
	{"mimecast.com", "mimecast"},
	{"messagelabs.com", "broadcom"},
	{"barracudanetworks.com", "barracuda"},
	{"iphmx.com", "cisco"},
	{"zoho.com", "zoho"},
	{"zoho.eu", "zoho"},
	{"amazonaws.com", "amazon-ses"},
	{"mailgun.org", "mailgun"},
	{"protonmail.ch", "proton"},
	{"messagingengine.com", "fastmail"},
	{"yandex.net", "yandex"},
}

var dkimSelectors = []struct{ selector, vendor string }{
	{"google", "google-workspace"},
	{"selector1", "microsoft-365"},
	{"selector2", "microsoft-365"},
	{"s1", "sendgrid"},
	{"s2", "sendgrid"},
	{"k1", "mailchimp"},
	{"mandrill", "mandrill"},
	{"pm", "postmark"},
	{"hs1", "hubspot"},
	{"hs2", "hubspot"},
	{"zendesk1", "zendesk"},
	{"zendesk2", "zendesk"},
	{"everlytickey1", "everlytic"},
	{"mail", "generic"},
	{"default", "generic"},
}

// saasTokens maps the start of a verification record to the vendor. A name=value
// record not listed here is reported under its own name.
var saasTokens = []struct{ prefix, vendor string }{
	{"google-site-verification=", "google"},
	{"ms=ms", "microsoft"},
	{"zoom-domain-verification=", "zoom"},
	{"zoom_verify_", "zoom"},
	{"box-domain-verification=", "box"},
	{"openai-domain-verification=", "openai"},
	{"anthropic-domain-verification-", "anthropic"},
	{"atlassian-domain-verification=", "atlassian"},
	{"adobe-idp-site-verification=", "adobe"},
	{"stripe-verification=", "stripe"},
	{"slack-domain-verification=", "slack"},
	{"wiz-domain-verification=", "wiz"},
	{"facebook-domain-verification=", "facebook"},
	{"apple-domain-verification=", "apple"},
	{"docusign=", "docusign"},
	{"dropbox-domain-verification=", "dropbox"},
	{"notion-domain-verification=", "notion"},
	{"github-verification=", "github"},
	{"_github-challenge", "github"},
	{"hubspot-developer-verification=", "hubspot"},
	{"onetrust-domain-verification=", "onetrust"},
	{"miro-verification=", "miro"},
	{"postman-domain-verification=", "postman"},
	{"1password-site-verification=", "1password"},
}

// DNSFacts reads what each domain's public DNS says: whether mail from it can be
// forged, who runs its mail, who may issue its certificates, and which vendors
// it has verified itself with.
func DNSFacts(ctx context.Context, client *http.Client, domains []string) *Result[DNSFact] {
	return newDoHClient(client).facts(ctx, domains)
}

func (c *dohClient) facts(ctx context.Context, domains []string) *Result[DNSFact] {
	return lookupEach(ctx, "doh", taskLimit, domains, func(ctx context.Context, i int) ([]DNSFact, error) {
		return c.domainFacts(ctx, domains[i])
	})
}

// domainFacts returns what could be learned, with the failures of the rest.
func (c *dohClient) domainFacts(ctx context.Context, domain string) ([]DNSFact, error) {
	var (
		facts []DNSFact
		errs  []error
	)
	add := func(typ, value, detail, record string) {
		facts = append(facts, DNSFact{domain, typ, value, detail, record})
	}

	apex, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		apex = domain
	}
	var (
		wg                                       sync.WaitGroup
		mx, txt, caa                             dnsAnswer
		dkim                                     []DNSFact
		dmarcRecord                              string
		inherited                                bool
		mxErr, txtErr, caaErr, dkimErr, dmarcErr error
	)
	wg.Go(func() { mx, mxErr = c.lookup(ctx, domain, "MX") })
	wg.Go(func() { txt, txtErr = c.lookup(ctx, domain, "TXT") })
	wg.Go(func() { caa, caaErr = c.lookup(ctx, domain, "CAA") })
	wg.Go(func() { dkim, dkimErr = c.dkim(ctx, domain) })
	wg.Go(func() { dmarcRecord, inherited, dmarcErr = c.dmarc(ctx, domain, apex) })
	wg.Wait()
	errs = append(errs, mxErr, txtErr, dmarcErr, dkimErr, caaErr)

	spf := ""
	for _, r := range txt.Records {
		if isSPF(r) {
			spf = r
		}
	}
	hosts := mxHosts(mx.Records)
	// The verdict needs all three answers: a failed lookup is not an absent record.
	if mxErr == nil && txtErr == nil && dmarcErr == nil {
		verdict, detail := emailVerdict(len(hosts) > 0, spf, dmarcRecord, inherited)
		add("email", verdict, detail, dmarcRecord)
	}
	if spf != "" {
		lookups, dead, err := c.walkSPF(ctx, domain, spf)
		errs = append(errs, err)
		value, detail := fmt.Sprintf("%d lookups", lookups), ""
		if lookups > spfLookupLimit {
			value, detail = fmt.Sprintf("more than %d lookups", spfLookupLimit), "over the limit: receivers treat the record as an error"
		}
		add("spf", value, detail, spf)
		for _, d := range dead {
			add("spf-dead-include", d, "the included name does not exist", "")
		}
	}

	var vendors []string
	for _, h := range hosts {
		v := mailVendor(h, apex)
		if !slices.Contains(vendors, v) {
			vendors = append(vendors, v)
			add("mail", v, "", h)
		}
	}
	facts = append(facts, dkim...)

	for _, r := range caa.Records {
		if ca := caaIssuer(r); ca != "" {
			add("caa", ca, "", r)
		}
	}
	seen := map[string]bool{}
	for _, r := range txt.Records {
		if v := saasVendor(r); v != "" && !seen[v] {
			seen[v] = true
			add("saas", v, "", r)
		}
	}
	return facts, errors.Join(errs...)
}

func isSPF(r string) bool {
	r = strings.ToLower(r)
	return r == "v=spf1" || strings.HasPrefix(r, "v=spf1 ")
}

// dmarc returns the policy that applies to domain: its own, or its registrable
// domain's.
func (c *dohClient) dmarc(ctx context.Context, domain, apex string) (record string, inherited bool, err error) {
	for _, d := range slices.Compact([]string{domain, apex}) {
		a, err := c.lookup(ctx, "_dmarc."+d, "TXT")
		if err != nil {
			return "", false, err
		}
		for _, r := range a.Records {
			if strings.HasPrefix(strings.ToLower(r), "v=dmarc1") {
				return r, d != domain, nil
			}
		}
	}
	return "", false, nil
}

// emailVerdict says whether mail claiming to be from the domain would be
// refused.
func emailVerdict(receivesMail bool, spf, dmarc string, inherited bool) (verdict, detail string) {
	policy, sub := dmarcTag(dmarc, "p"), dmarcTag(dmarc, "sp")
	if sub == "" {
		sub = policy
	}
	if inherited {
		policy = sub
	}
	switch {
	case spf == "" && dmarc == "" && !receivesMail:
		return emailNoMail, "no MX, SPF or DMARC"
	case dmarc == "":
		return emailSpoofable, "no DMARC"
	case strings.HasSuffix(strings.ToLower(strings.TrimSpace(spf)), "+all"):
		return emailSpoofable, "SPF allows every sender (+all)"
	case policy != "quarantine" && policy != "reject":
		return emailSpoofable, "DMARC p=" + cmp.Or(policy, "none")
	case sub != "quarantine" && sub != "reject":
		return emailSubdomainsOnly, "DMARC p=" + policy + ", sp=" + cmp.Or(sub, "none")
	}
	return emailProtected, "DMARC p=" + policy
}

func dmarcTag(record, tag string) string {
	for part := range strings.SplitSeq(record, ";") {
		if k, v, ok := strings.Cut(part, "="); ok && strings.EqualFold(strings.TrimSpace(k), tag) {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return ""
}

// walkSPF counts the DNS lookups evaluating record costs, following includes
// until the limit is passed, and lists the included names that do not exist.
func (c *dohClient) walkSPF(ctx context.Context, domain, record string) (lookups int, dead []string, err error) {
	seen := map[string]bool{strings.ToLower(domain): true}
	var errs []error
	var walk func(string)
	walk = func(rec string) {
		for _, term := range strings.Fields(strings.ToLower(rec))[1:] {
			if lookups > spfLookupLimit {
				return
			}
			term = strings.TrimLeft(term, "+-~?")
			name, arg, hasArg := strings.Cut(term, ":")
			if !hasArg {
				if k, v, ok := strings.Cut(term, "="); ok {
					name, arg = k, v
				}
			}
			name, _, _ = strings.Cut(name, "/")
			switch name {
			case "a", "mx", "ptr", "exists":
				lookups++
				continue
			case "include", "redirect":
				lookups++
			default:
				continue
			}
			// A macro depends on the message being checked, so it cannot be followed.
			if arg == "" || strings.Contains(arg, "%") || seen[arg] {
				continue
			}
			seen[arg] = true
			a, err := c.lookup(ctx, arg, "TXT")
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if a.Status == dnsNXDomain {
				dead = append(dead, arg)
			}
			for _, r := range a.Records {
				if isSPF(r) {
					walk(r)
				}
			}
		}
	}
	walk(record)
	return lookups, dead, errors.Join(errs...)
}

func mxHosts(records []string) []string {
	var hosts []string
	for _, r := range records {
		f := strings.Fields(r)
		if len(f) == 0 {
			continue
		}
		// "0 ." is a null MX: the domain takes no mail.
		if h := normalizeHost(f[len(f)-1]); h != "" {
			hosts = addUnique(hosts, h)
		}
	}
	return hosts
}

func underDomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func mailVendor(host, apex string) string {
	if underDomain(host, apex) {
		return "self-hosted"
	}
	for _, v := range mailVendors {
		if underDomain(host, v.suffix) {
			return v.vendor
		}
	}
	return host
}

func (c *dohClient) dkim(ctx context.Context, domain string) ([]DNSFact, error) {
	has := func(selector string) (string, error) {
		a, err := c.lookup(ctx, selector+"._domainkey."+domain, "TXT")
		for _, r := range a.Records {
			if strings.Contains(strings.ReplaceAll(r, " ", ""), "p=") {
				return r, nil
			}
		}
		return "", err
	}
	// A domain that answers for a made-up selector answers for all of them.
	if r, err := has(strings.ToLower(rand.Text())); r != "" || err != nil {
		return nil, err
	}
	var (
		wg      sync.WaitGroup
		records = make([]string, len(dkimSelectors))
		errs    = make([]error, len(dkimSelectors))
	)
	for i, s := range dkimSelectors {
		wg.Go(func() { records[i], errs[i] = has(s.selector) })
	}
	wg.Wait()
	var facts []DNSFact
	for i, s := range dkimSelectors {
		if records[i] == "" {
			continue
		}
		facts = append(facts, DNSFact{domain, "dkim", s.vendor, "selector " + s.selector, records[i]})
	}
	return facts, errors.Join(errs...)
}

// caaIssuer reads the CA out of `0 issue "digicert.com; policy=ev"`. Google
// quotes the value, Cloudflare may answer in the generic hex form (RFC 3597).
func caaIssuer(record string) string {
	f := strings.Fields(record)
	if len(f) < 3 || (f[1] != "issue" && f[1] != "issuewild") {
		return ""
	}
	ca, _, _ := strings.Cut(strings.Trim(strings.Join(f[2:], " "), `"`), ";")
	return strings.TrimSpace(ca)
}

// saasVendor names the vendor of a verification record, or "" for a record that
// is something else.
func saasVendor(record string) string {
	r := strings.ToLower(strings.TrimSpace(record))
	if strings.HasPrefix(r, "v=") {
		return ""
	}
	for _, t := range saasTokens {
		if strings.HasPrefix(r, t.prefix) {
			return t.vendor
		}
	}
	// "<vendor>-verification=<token>": the name part tells the vendor.
	name, value, ok := strings.Cut(r, "=")
	if !ok || value == "" || len(name) < 3 || len(name) > 60 || strings.ContainsAny(name, " \"/+") {
		return ""
	}
	if m := verificationName.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return name
}

// verificationName is how vendors name these records: "acme-domain-verification",
// sometimes with an account id after it.
var verificationName = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]*?)[-_](?:(?:domain|site)[-_])?verif(?:y|ication)(?:[-_].*)?$`)
