package osint

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// isolateConfig points every config lookup at an empty home.
func isolateConfig(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "native"))
	t.Setenv("SUBFINDER_CONFIG", "")
	t.Setenv("SUBFINDER_PROVIDER_CONFIG", "")
	// Drop every provider key of the developer's shell, whatever the provider.
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasSuffix(k, "_KEY") || strings.HasSuffix(k, "_TOKEN") || strings.HasSuffix(k, "_EMAIL") || strings.HasSuffix(k, "_ID") {
			t.Setenv(k, "") // restores the value after the test
			_ = os.Unsetenv(k)
		}
	}
	return home
}

func write(t *testing.T, path, body string, age time.Duration) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	at := time.Now().Add(-age)
	require.NoError(t, os.Chtimes(path, at, at))
}

// The newest file with a key wins per provider, whichever directory it is in,
// and an empty template never hides a filled entry.
func TestLoadToolConfigMerges(t *testing.T) {
	home := isolateConfig(t)
	old := filepath.Join(home, "native", "subfinder", "provider-config.yaml")
	recent := filepath.Join(home, ".config", "subfinder", "provider-config.yaml")
	write(t, old, "shodan: [old-shodan-key]\nvirustotal: [only-in-old]\ngithub: []\n", 48*time.Hour)
	write(t, recent, "shodan: [new-shodan-key]\nvirustotal: []\n", time.Hour)

	cfg, err := LoadToolConfig(ToolSubfinder, "")
	require.NoError(t, err)
	assert.Equal(t, []string{"new-shodan-key"}, cfg.Providers["shodan"])
	assert.Equal(t, []string{"only-in-old"}, cfg.Providers["virustotal"])
	assert.NotContains(t, cfg.Providers, "github")
	assert.Equal(t, recent, cfg.ProviderFrom["shodan"])
	assert.Equal(t, old, cfg.ProviderFrom["virustotal"])

	// An explicit file is the only one read.
	cfg, err = LoadToolConfig(ToolSubfinder, old)
	require.NoError(t, err)
	assert.Equal(t, []string{"old-shodan-key"}, cfg.Providers["shodan"])
	_, err = LoadToolConfig(ToolSubfinder, filepath.Join(home, "missing.yaml"))
	require.Error(t, err)

	// So is the one subfinder's own variable names.
	t.Setenv("SUBFINDER_PROVIDER_CONFIG", old)
	cfg, err = LoadToolConfig(ToolSubfinder, "")
	require.NoError(t, err)
	assert.Equal(t, []string{"old-shodan-key"}, cfg.Providers["shodan"])
}

func TestLoadToolConfigErrorHidesValues(t *testing.T) {
	home := isolateConfig(t)
	write(t, filepath.Join(home, ".config", "uncover", "provider-config.yaml"), "shodan: [supersecretvalue\n  x: {", 0)
	_, err := LoadToolConfig(ToolUncover, "")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "supersecretvalue")
	assert.Contains(t, err.Error(), "provider-config.yaml")
}

func TestRedactor(t *testing.T) {
	r := newRedactor(map[string][]string{"fofa": {"me@example.com:0123456789abcdef"}, "x": {"k+/key12345"}})
	got := r.text("GET https://h/?key=0123456789abcdef&b=k%2B%2Fkey12345: refused")
	assert.NotContains(t, got, "0123456789abcdef")
	assert.NotContains(t, got, "key12345")
	assert.Contains(t, got, "refused")
	assert.Equal(t, "plain", newRedactor(nil).text("plain"))
}

func TestPlanSubdomains(t *testing.T) {
	p := planSubdomains(nil, nil, false, nil)
	assert.Subset(t, p.native, []string{sourceCertSpotter, sourceCRTSh})
	assert.NotEmpty(t, p.subfinder)
	assert.Contains(t, p.noKey, "virustotal")

	// With a key Cert Spotter runs through subfinder, crt.sh never does.
	p = planSubdomains([]string{"CrtSh", "certspotter", "virustotal"}, nil, false,
		map[string][]string{"certspotter": {"k"}, "virustotal": {"k"}})
	assert.Equal(t, []string{sourceCRTSh}, p.native)
	assert.Equal(t, []string{"certspotter", "virustotal"}, p.subfinder)

	p = planSubdomains([]string{"crtsh", "certspotter"}, []string{"CRTSH"}, false, nil)
	assert.Equal(t, []string{sourceCertSpotter}, p.native)
}

func TestSubdomainsFromCertificateLogs(t *testing.T) {
	isolateConfig(t)
	var crtCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/crt":
			if crtCalls.Add(1) == 1 { // crt.sh sheds load with 502s
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = fmt.Fprint(w, `[{"common_name":"a.example.com","name_value":"*.a.example.com\nB.example.com\nnotexample.com"}]`)
		default:
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	defer srv.Close()
	ct := newCTClient(srv.Client())
	ct.crtShURL, ct.certSpotterURL, ct.retryWait = srv.URL+"/crt", srv.URL+"/spotter", time.Millisecond

	cfg, err := LoadToolConfig(ToolSubfinder, "")
	require.NoError(t, err)
	var streamed []string
	res, err := Subdomains(context.Background(), cfg, []string{"example.com"},
		SubdomainOptions{Sources: []string{"crtsh", "certspotter"}, ct: ct}, func(h Host) { streamed = append(streamed, h.Host) })
	require.NoError(t, err)
	var hosts []string
	for _, h := range res.Items {
		hosts = append(hosts, h.Host)
		assert.Equal(t, []string{"crtsh"}, h.Sources)
	}
	assert.Equal(t, []string{"a.example.com", "b.example.com"}, hosts)
	assert.ElementsMatch(t, hosts, streamed)
	require.Len(t, res.Errors, 1)
	assert.Equal(t, "certspotter", res.Errors[0].Source)
	assert.Contains(t, res.Errors[0].Error, "429")
}

func TestResolveEngines(t *testing.T) {
	home := isolateConfig(t)
	write(t, filepath.Join(home, ".config", "uncover", "provider-config.yaml"), "shodan: [k1]\nfofa: ['a@b.c:k2']\n", 0)
	cfg, err := LoadToolConfig(ToolUncover, "")
	require.NoError(t, err)

	got, err := ResolveEngines(cfg, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"shodan"}, got)
	got, err = ResolveEngines(cfg, []string{"all"})
	require.NoError(t, err)
	assert.Equal(t, []string{"fofa", "shodan"}, got)
	_, err = ResolveEngines(cfg, []string{"censys"})
	require.ErrorContains(t, err, "no API key (these do: fofa, shodan)")
	_, err = ResolveEngines(cfg, []string{"nope"})
	require.ErrorContains(t, err, "unknown engine")
}

func TestPortTargets(t *testing.T) {
	got, err := PortTargets([]string{"192.0.2.9/30", "192.0.2.8", "2001:db8::1"})
	require.NoError(t, err)
	assert.Len(t, got, 5)
	for _, bad := range []string{"example.com", "10.0.0.0/8", "::/0"} {
		_, err := PortTargets([]string{bad})
		require.Error(t, err, bad)
	}
	// The last range of the address space ends instead of wrapping.
	got, err = PortTargets([]string{"255.255.255.254/31"})
	require.NoError(t, err)
	assert.Len(t, got, 2)
}

func TestInternetDB(t *testing.T) {
	var limited atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/192.0.2.1":
			if limited.Add(1) == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = fmt.Fprint(w, `{"ip":"192.0.2.1","ports":[80,443],"hostnames":["a.test"],"cpes":[],"vulns":[],"tags":[]}`)
		case "/192.0.2.2":
			w.WriteHeader(http.StatusNotFound)
		case "/192.0.2.3":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	db := NewInternetDB(srv.Client())
	db.baseURL, db.retryWait = srv.URL+"/", time.Millisecond
	addrs, err := PortTargets([]string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"})
	require.NoError(t, err)
	res := db.Lookup(context.Background(), addrs, nil)
	require.Len(t, res.Items, 1)
	assert.Equal(t, []int{80, 443}, res.Items[0].Ports)
	errs := res.Errors
	require.Len(t, errs, 2) // unknown address 192.0.2.2 is not a failure
	assert.Contains(t, errs[0].Error, "rate limited")
	assert.Contains(t, errs[1].Error, "500")
}

func plainPages(srv *httptest.Server) *PageFetcher {
	f := NewPageFetcher(5*time.Second, "", false, "")
	f.client = srv.Client()
	return f
}

const bgpheASPage = `<html><title>AS64500 - bgp.he.net</title>Hurricane Electric
<table id='table_prefixes4'><thead><tr><th>Prefix</th></tr></thead><tbody><tr>
<td><div><img alt="IRR Valid" title="IRR Valid"></div><a href="/net/192.0.2.0/24">192.0.2.0/24</a></td>
<td>Example, Inc. <div class="flag"><img title="Netherlands"></div></td></tr></tbody></table>
<table id='table_peers4'><tbody><tr><td><a>198.51.100.0/24</a></td></tr></tbody></table></html>`

const bgpheSearchPage = `<html><title>x - bgp.he.net</title>Hurricane Electric<table><tbody>
<tr><td><a href="/AS64500">AS64500</a></td><td>ASN</td><td><div class="flag"><img title="France"></div>Example, Inc.</td></tr>
<tr><td><a>203.0.113.0/24</a></td><td>Route</td><td>Example, Inc.</td></tr>
<tr><td>example.com</td><td>Host</td><td>x</td></tr></tbody></table></html>`

func TestNetworks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/data/announced-prefixes/data.json":
			_, _ = fmt.Fprint(w, `{"data":{"prefixes":[{"prefix":"192.0.2.0/24"},{"prefix":"2001:db8::/32"}]}}`)
		case "/data/as-overview/data.json":
			_, _ = fmt.Fprint(w, `{"data":{"holder":"EXAMPLE"}}`)
		case "/data/network-info/data.json":
			_, _ = fmt.Fprint(w, `{"data":{"asns":["64500"],"prefix":"192.0.2.0/24"}}`)
		case "/192.0.2.7/json":
			_, _ = fmt.Fprint(w, `{"org":"AS64500 Example, Inc.","country":"NL"}`)
		case "/AS64500":
			_, _ = fmt.Fprint(w, bgpheASPage)
		case "/search":
			_, _ = fmt.Fprint(w, bgpheSearchPage)
		default: // asnlookup's bot check
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprint(w, "Just a moment...")
		}
	}))
	defer srv.Close()
	c := NewNetworkClient(srv.Client(), plainPages(srv))
	c.table = testASNTable(t)
	c.ripestatURL, c.bgpheURL, c.asnlookupURL, c.ipinfoURL = srv.URL+"/data", srv.URL, srv.URL, srv.URL
	ctx := context.Background()

	res, err := c.Networks(ctx, []string{"as64500"}, nil)
	require.NoError(t, err)
	require.Len(t, res.Items, 2, "%+v", res.Items)
	assert.Equal(t, "192.0.2.0/24", res.Items[0].CIDR)
	assert.Equal(t, []string{"bgphe", "ripestat"}, res.Items[0].Sources)
	assert.Equal(t, "Netherlands", res.Items[0].Country)
	assert.Equal(t, []string{"asnlookup", "bgphe", "ripestat"}, res.Sources)
	require.Len(t, res.Errors, 1)
	assert.Contains(t, res.Errors[0].Error, "bot check")

	res, err = c.Networks(ctx, []string{"192.0.2.7"}, nil)
	require.NoError(t, err)
	require.Empty(t, res.Errors)
	require.Len(t, res.Items, 2)
	assert.Equal(t, Network{CIDR: "192.0.2.0/24", ASN: "AS64500", Org: "EXAMPLE", Query: "192.0.2.7", Sources: []string{"ripestat"}}, res.Items[0])

	res, err = c.Networks(ctx, []string{"Example"}, nil)
	require.NoError(t, err)
	var values []string
	for _, n := range res.Items {
		values = append(values, n.Value())
	}
	assert.ElementsMatch(t, []string{"203.0.113.0/24", "AS64500", "192.0.2.0/25", "192.0.2.128/26"}, values, "bgp.he.net's and the AS table's")

	_, err = c.Networks(ctx, []string{"Example"}, []string{"ipinfo"})
	require.Error(t, err)
	_, err = c.Networks(ctx, []string{"AS1"}, []string{"nope"})
	require.ErrorContains(t, err, "unknown source")
}

const builtwithPage = `<html><h1>example.com Website Relationship Profile</h1><table>
<tr id="related-other.com"><td><a href="/relationships/other.test">other.test</a></td></tr>
<tr><td><table><tr><td><a href="/relationships/tag/UA-111">UA-111</a></td></tr></table></td></tr>
<tr id="related-www.example.com"><td></td></tr><tr><td></td></tr></table></html>`

const viewdnsPage = `<table><tr><td><table border="1"><tr><td>Domain Name</td><td>Creation Date</td></tr>
<tr><td>other.com</td><td>2020-01-01</td></tr><tr><td>dead.org</td><td>x</td></tr><tr><td>solo.io</td><td>2021-01-01</td></tr></table></td></tr></table>`

func testCert(t *testing.T, org string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{org}}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

// fakeDNS answers DNS over HTTPS from a map of "TYPE name" to records.
func fakeDNS(w http.ResponseWriter, r *http.Request, records map[string][]string) {
	name, typ := r.URL.Query().Get("name"), r.URL.Query().Get("type")
	type answer struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	}
	out := struct {
		Status int
		Answer []answer
	}{Status: dnsNXDomain}
	for k := range records {
		if strings.HasSuffix(k, " "+name) {
			out.Status = dnsOK
		}
	}
	for _, d := range records[typ+" "+name] {
		out.Answer = append(out.Answer, answer{5, "alias.test."}, answer{dnsTypeCodes[typ], d})
	}
	_ = json.NewEncoder(w).Encode(out)
}

func TestRelated(t *testing.T) {
	cert, cdnCert := testCert(t, "Example, Inc."), testCert(t, "Fastly, Inc.")
	dns := map[string][]string{
		"NS example.com": {"ns1.host.test.", "ns2.host.test."}, "TXT example.com": {`"example-verification=abc"`},
		"NS other.com": {"ns2.host.test.", "NS1.host.test."}, "MX other.com": {"10 mx.example.com."}, "TXT other.com": {"example-verification=abc"},
		"NS org.net": {"ns.else.test."}, "TXT org.net": {"v=spf1 include:_spf.example.com ~all"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.URL.Path == "/spotter":
			if q.Get("after") == "" {
				_, _ = fmt.Fprint(w, `[{"id":"1","dns_names":["*.other.com","api.example.com"]}]`)
				return
			}
			_, _ = fmt.Fprint(w, `[]`)
		case r.URL.Path == "/crt" && q.Get("d") == "7":
			_, _ = w.Write(cdnCert)
		case r.URL.Path == "/crt" && q.Get("d") == "8":
			_, _ = w.Write(cert)
		case r.URL.Path == "/crt" && q.Get("q") != "":
			_, _ = fmt.Fprint(w, `[{"id":6,"issuer_name":"O=Let's Encrypt"},{"id":7,"issuer_name":"CN=Some CA"},{"id":8,"issuer_name":"CN=DigiCert EV RSA CA G2"}]`)
		case r.URL.Path == "/crt" && q.Get("O") == "Example, Inc.":
			_, _ = fmt.Fprint(w, `[{"common_name":"www.org.net"},{"common_name":"shop.org.net"},{"common_name":"dead.org"},{"common_name":"printer.internal"}]`)
		case r.URL.Path == "/bw/tag/UA-111111":
			_, _ = fmt.Fprint(w, `<h1>UA-111111</h1>Connected Domains<table><tr><td><a href="/relationships/www.other.com">www.other.com</a></td></tr></table>`)
		case strings.HasPrefix(r.URL.Path, "/bw/"):
			_, _ = fmt.Fprint(w, builtwithPage)
		case r.URL.Path == "/viewdns":
			_, _ = fmt.Fprint(w, viewdnsPage)
		case r.URL.Path == "/viewdns-api":
			_, _ = fmt.Fprintf(w, `{"response":{"total_pages":"2","matches":[{"domain":"p%s.com"}]}}`, q.Get("page"))
		case r.URL.Path == "/gleif":
			assert.Equal(t, "example", q.Get("filter[entity.legalName]"))
			_, _ = fmt.Fprint(w, `{"data":[{"attributes":{"entity":{"legalName":{"name":"Example Granite LLP"}}}},{"attributes":{"entity":{"legalName":{"name":"EXAMPLE, INC."}}}}]}`)
		case r.URL.Path == "/dns":
			fakeDNS(w, r, dns)
		case r.URL.Path == "/rdap.json":
			_, _ = fmt.Fprintf(w, `{"services":[[["com"],["http://%s/rdap/"]]]}`, r.Host)
		case r.URL.Path == "/rdap/domain/other.com":
			_, _ = fmt.Fprint(w, `{"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Reg Ltd"]]]},{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text",""],["org",{},"text","EXAMPLE INC"]]]}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	t.Setenv(ViewDNSKeyEnv, "")
	c := NewRelatedClient(srv.Client(), plainPages(srv))
	c.ct.crtShURL, c.ct.certSpotterURL = srv.URL+"/crt", srv.URL+"/spotter"
	c.builtwithURL, c.viewdnsURL, c.viewdnsAPIURL = srv.URL+"/bw/", srv.URL+"/viewdns", srv.URL+"/viewdns-api"
	c.gleifURL, c.rdap.bootstrapURL, c.doh.urls = srv.URL+"/gleif", srv.URL+"/rdap.json", []string{srv.URL + "/dns"}
	ctx := context.Background()

	res, err := c.Related(ctx, []string{"www.example.com"}, RelatedOptions{})
	require.NoError(t, err)
	require.Empty(t, res.Errors)
	assert.Equal(t, []string{"Example, Inc."}, res.Names, "the CDN's own company name is not the owner's")
	assert.Equal(t, []string{"Example Granite LLP"}, res.SimilarNames)
	byDomain := map[string]RelatedDomain{}
	for _, r := range res.Items {
		byDomain[r.Domain] = r
	}
	require.Len(t, byDomain, 4, "%+v", res.Items)
	assert.Equal(t, RelatedDomain{
		Domain: "other.com", Query: "www.example.com", Grade: GradeConfirmed, Sources: []string{"builtwith", "certs", "whois"},
		Evidence: []string{"owned-mx", "registrant", "shared-cert", "shared-ns", "shared-token", "tag:UA-111", "whois"},
		Hosts:    []string{"other.com"}, Registrar: "Reg Ltd", Registrant: "EXAMPLE INC",
	}, byDomain["other.com"])
	assert.Equal(t, "other.com", res.Items[0].Domain, "best grade first")
	assert.Equal(t, GradeLikely, byDomain["org.net"].Grade)
	assert.Equal(t, []string{"org-cert", "spf-include"}, byDomain["org.net"].Evidence)
	assert.Equal(t, []string{"shop.org.net", "www.org.net"}, byDomain["org.net"].Hosts)
	assert.Equal(t, GradeLapsed, byDomain["dead.org"].Grade)

	res, err = c.Related(ctx, []string{"Example, Inc."}, RelatedOptions{Sources: []string{"certs"}, NoVerify: true})
	require.NoError(t, err)
	require.Len(t, res.Items, 2)
	assert.Equal(t, GradePossible, res.Items[0].Grade)

	c.viewdnsKey = "secret-viewdns"
	res, err = c.Related(ctx, []string{"example.com"}, RelatedOptions{Sources: []string{"whois"}, NoVerify: true})
	require.NoError(t, err)
	assert.Len(t, res.Items, 2, "both API pages")

	_, err = c.Related(ctx, []string{"Example Inc"}, RelatedOptions{Sources: []string{"builtwith"}})
	require.Error(t, err)

	// A tracking id is only looked up on BuiltWith.
	res, err = c.Related(ctx, []string{"ua-111111"}, RelatedOptions{NoVerify: true})
	require.NoError(t, err)
	assert.Equal(t, []string{"builtwith"}, res.Sources)
	require.Len(t, res.Items, 1)
	assert.Equal(t, []string{"tag:UA-111111"}, res.Items[0].Evidence)
	assert.False(t, tagPattern.MatchString("ACME-1"))
	assert.True(t, tagPattern.MatchString("GTM-KLQXL8V"))
}

func TestDNSFacts(t *testing.T) {
	records := map[string][]string{
		"MX example.com":                    {"1 aspmx.l.google.com.", "5 mx.example.com."},
		"TXT example.com":                   {`"v=spf1 a include:_spf.ok.test " "include:gone.test include:%{i}.macro.test ~all"`, `"MS=ms123"`, `"acme-site-verification=x"`, `"bare0random1string"`},
		"TXT _spf.ok.test":                  {"v=spf1 mx exists:x.test -all"},
		"TXT _dmarc.example.com":            {"v=DMARC1; p=reject; sp=none"},
		"CAA example.com":                   {`0 issue "digicert.com; policy=ev"`, `0 iodef "mailto:a@example.com"`},
		"TXT google._domainkey.example.com": {"v=DKIM1; k=rsa; p=MIG"},
		"TXT x._domainkey.wild.org":         {"unused"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" || r.URL.Query().Get("name") == "down.org" {
			_, _ = fmt.Fprint(w, `{"Status":2}`)
			return
		}
		fakeDNS(w, r, records)
	}))
	defer srv.Close()
	c := newDoHClient(srv.Client())
	c.urls = []string{srv.URL + "/broken", srv.URL + "/dns"} // the second resolver answers

	res := c.facts(context.Background(), []string{"example.com"})
	require.Empty(t, res.Errors)
	var got []string
	for _, f := range res.Items {
		got = append(got, f.Type+" "+f.Value)
	}
	assert.Equal(t, []string{
		"email subdomains-spoofable", "spf 6 lookups", "spf-dead-include gone.test", "mail google-workspace", "mail self-hosted",
		"dkim google-workspace", "caa digicert.com", "saas microsoft", "saas acme",
	}, got)

	// A failed lookup gives an error and no verdict, not "spoofable".
	res = c.facts(context.Background(), []string{"down.org"})
	require.Len(t, res.Errors, 1)
	for _, f := range res.Items {
		assert.NotEqual(t, "email", f.Type)
	}
}

func TestEmailVerdict(t *testing.T) {
	for _, tc := range []struct {
		mx         bool
		spf, dmarc string
		inherited  bool
		want       string
	}{
		{false, "", "", false, emailNoMail},
		{true, "", "", false, emailSpoofable},
		{true, "v=spf1 -all", "", false, emailSpoofable},
		{true, "v=spf1 +all", "v=DMARC1; p=reject", false, emailSpoofable},
		{true, "v=spf1 -all", "v=DMARC1; p=none", false, emailSpoofable},
		{true, "v=spf1 -all", "v=DMARC1;p=quarantine;sp=none", false, emailSubdomainsOnly},
		{true, "v=spf1 -all", "v=DMARC1;p=quarantine;sp=none", true, emailSpoofable},
		{true, "v=spf1 -all", "v=DMARC1; p=REJECT", true, emailProtected},
	} {
		got, _ := emailVerdict(tc.mx, tc.spf, tc.dmarc, tc.inherited)
		assert.Equal(t, tc.want, got, "%+v", tc)
	}
}

func TestReverseDNS(t *testing.T) {
	assert.Equal(t, "4.3.2.1.in-addr.arpa", reverseName(netip.MustParseAddr("1.2.3.4")))
	assert.Equal(t, "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", reverseName(netip.MustParseAddr("2001:db8::1")))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fakeDNS(w, r, map[string][]string{"PTR 1.2.0.192.in-addr.arpa": {"Host.Example.com."}})
	}))
	defer srv.Close()
	c := newDoHClient(srv.Client())
	c.urls = []string{srv.URL}
	res := c.reverse(context.Background(), []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}, nil)
	require.Empty(t, res.Errors)
	assert.Equal(t, []PTRRecord{{"192.0.2.1", "host.example.com"}}, res.Items)
}

func TestTenants(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/getuserrealm.srf":
			_, _ = fmt.Fprint(w, `{"NameSpaceType":"Federated","AuthURL":"https://example.okta.com/app/x","FederationBrandName":"Example"}`)
		case "/example.com/v2.0/.well-known/openid-configuration":
			_, _ = fmt.Fprint(w, `{"issuer":"https://login.microsoftonline.com/11-22/v2.0","tenant_region_scope":"EU"}`)
		case "/example.okta.com/.well-known/openid-configuration":
			_, _ = fmt.Fprint(w, `{"issuer":"https://example.okta.com"}`)
		case "/example.eu.auth0.com/.well-known/openid-configuration":
			_, _ = fmt.Fprint(w, `{"issuer":"https://example.eu.auth0.com/"}`)
		case "/example.jp.auth0.com/.well-known/openid-configuration":
			_, _ = fmt.Fprint(w, `{"issuer":"https://someone-else.jp.auth0.com/"}`)
		case "/example.au.auth0.com/.well-known/openid-configuration":
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := &tenantClient{http: srv.Client(), microsoftURL: srv.URL, hostURL: func(h string) string { return srv.URL + "/" + h }}
	res, err := c.tenants(context.Background(), []string{"example.com"}, nil)
	require.NoError(t, err)
	assert.Equal(t, []Tenant{
		{Domain: "example.com", Provider: "auth0", Tenant: "example.eu.auth0.com", Confidence: tenantNameMatch},
		{Domain: "example.com", Provider: "microsoft", Tenant: "11-22", Type: "federated", Brand: "Example", Region: "EU", SignIn: "example.okta.com", Confidence: tenantConfirmed},
		{Domain: "example.com", Provider: "okta", Tenant: "example.okta.com", Confidence: tenantConfirmed},
	}, res.Items)
	require.Len(t, res.Errors, 1)
	assert.Contains(t, res.Errors[0].Error, "429")
}

func TestLinkedApps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("source.web.site") {
		case "https://example.com":
			app := `{"relation":"delegate_permission/common.%s","target":{"androidApp":{"packageName":"com.example","certificate":{"sha256Fingerprint":"%s"}}}}`
			_, _ = fmt.Fprintf(w, `{"statements":[`+app+`,`+app+`,{"relation":"delegate_permission/common.get_login_creds","target":{"web":{"site":"https://example.com."}}}]}`,
				"handle_all_urls", "AA", "get_login_creds", "BB")
		case "https://www.example.com":
			_, _ = fmt.Fprint(w, `{"errorCode":["ERROR_CODE_FETCH_ERROR"],"debugString":"404 Not Found"}`)
		default:
			_, _ = fmt.Fprint(w, `{"errorCode":["ERROR_CODE_FETCH_ERROR"],"debugString":"timeout"}`)
		}
	}))
	defer srv.Close()
	res := linkedApps(context.Background(), srv.Client(), srv.URL, []string{"example.com", "api.example.com"})
	assert.Equal(t, []LinkedApp{{Site: "example.com", Platform: "android", App: "com.example",
		Relations: []string{"handle_all_urls", "get_login_creds"}, Fingerprints: []string{"AA", "BB"}}}, res.Items)
	require.Len(t, res.Errors, 1, "a missing file is not a failure, an unreadable one is")
	assert.Equal(t, "api.example.com", res.Errors[0].Query)
}

func TestCodeSearch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			raw, _ := io.ReadAll(r.Body)
			assert.Contains(t, string(raw), `"query":"example.com"`)
			_, _ = fmt.Fprint(w, "event: message\ndata: "+`{"result":{"content":[{"type":"text","text":"Repository: o/r\nPath: a b.txt\nURL: https://github.com/o/r/blob/main/a b.txt\nLicense: MIT\n\nSnippets:\n--- Snippet 1 (Line 7) ---\nhost = example.com"}]}}`+"\n\n")
		case "/.api/search/stream":
			assert.Contains(t, r.URL.Query().Get("q"), `"example.com"`)
			_, _ = fmt.Fprint(w, "event: matches\ndata: [{\"type\":\"content\",\"repository\":\"github.com/o/t\",\"path\":\"d.rs\",\"commit\":\"abc\",\"lineMatches\":[{\"line\":\"x example.com\"}]}]\n\n"+
				"event: progress\ndata: {\"done\":true,\"skipped\":[{\"title\":\"1 backend unavailable\",\"severity\":\"warn\"},{\"title\":\"forks\",\"severity\":\"info\"}]}\n\n")
		case "/search/code":
			assert.Equal(t, "Bearer tok-0123456789", r.Header.Get("Authorization"))
			assert.Equal(t, `"example.com"`, r.URL.Query().Get("q"))
			_, _ = fmt.Fprint(w, `{"items":[{"path":"x.env","html_url":"https://github.com/o/r/blob/1/x.env","repository":{"full_name":"o/r"},"text_matches":[{"fragment":"example.com"}]}]}`)
		}
	}))
	defer srv.Close()
	c := NewCodeClient(srv.Client(), []string{"tok-0123456789"})
	c.grepappURL, c.githubURL, c.sourcegraphURL, c.pageWait = srv.URL+"/mcp", srv.URL, srv.URL, time.Millisecond
	res, err := c.CodeSearch(context.Background(), []string{"example.com"}, []string{"grepapp", "sourcegraph", "github"}, 3, nil)
	require.NoError(t, err)
	require.Len(t, res.Errors, 1)
	assert.Equal(t, "partial results: 1 backend unavailable", res.Errors[0].Error)
	require.Len(t, res.Items, 3)
	assert.Equal(t, "https://github.com/o/t/blob/abc/d.rs", res.Items[2].URL)
	assert.Equal(t, "https://github.com/o/r/blob/main/a b.txt", res.Items[0].URL)
	assert.Equal(t, "host = example.com", res.Items[0].Snippet)

	c.tokens = nil
	res, err = c.CodeSearch(context.Background(), []string{"example.com"}, []string{"github"}, 1, nil)
	require.NoError(t, err)
	require.Len(t, res.Errors, 1)
	assert.Contains(t, res.Errors[0].Error, "GITHUB_TOKEN")
}

// The browser is tried when the plain answer is not the page, and a page that
// never appears is an error rather than an empty result.
func TestPageFetcherBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("starts Chrome")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/late":
			_, _ = fmt.Fprint(w, `<body><script>setTimeout(()=>{document.body.innerHTML='<p>rea'+'dy</p>'},300)</script></body>`)
		case "/json":
			if r.Header.Get("Sec-Fetch-Mode") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"a":"<b>"}`)
		default:
			_, _ = fmt.Fprint(w, "blocked")
		}
	}))
	defer srv.Close()
	f := NewPageFetcher(20*time.Second, "", true, "")
	defer f.Close()
	if f.browserPath == "" {
		t.Skip("no Chrome installed")
	}
	ready := func(s string) bool { return strings.Contains(s, "<p>ready</p>") }
	body, err := f.Get(context.Background(), srv.URL+"/late", ready)
	require.NoError(t, err)
	assert.Contains(t, body, "ready")
	body, err = f.Get(context.Background(), srv.URL+"/json", jsonDocument)
	require.NoError(t, err)
	assert.JSONEq(t, `{"a":"<b>"}`, body)

	f.timeout = 2 * time.Second
	_, err = f.Get(context.Background(), srv.URL+"/never", ready)
	require.ErrorIs(t, err, errBotCheck)

	f.browserPath = ""
	_, err = f.Get(context.Background(), srv.URL+"/late", ready)
	require.ErrorIs(t, err, errBotCheck)
}

func TestPrefixesIn(t *testing.T) {
	assert.Equal(t, []string{"192.0.2.0/24", "2001:db8::/32"}, prefixesIn(`["192.0.2.0/24","2001:db8::/32","x/99","1.2.3/8"]`))
	_, err := netip.ParsePrefix("192.0.2.0/24")
	require.NoError(t, err)
}

// testASNTable serves a small table, and fails the test if it is downloaded
// more than once.
func testASNTable(t *testing.T) *asnTable {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte("192.0.2.0\t192.0.2.191\t64500\tNL\tEXAMPLE - Example, Inc.\n" +
		"192.0.2.192\t192.0.2.255\t0\tNone\tNot routed\n" +
		"198.51.100.0\t198.51.100.255\t64501\tUS\tOTHER\n" +
		"2001:db8::\t2001:db8::ffff\t64501\tUS\tOTHER\n"))
	require.NoError(t, zw.Close())
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		assert.EqualValues(t, 1, hits.Add(1), "the table is downloaded once")
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(srv.Close)
	return &asnTable{http: srv.Client(), url: srv.URL, path: filepath.Join(t.TempDir(), "cache", asnTableFile)}
}

func TestClusterAndEdges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fakeDNS(w, r, map[string][]string{"A www.example.com": {"192.0.2.7", "198.51.100.1"}, "A cdn.example.com": {"104.16.0.1"}})
	}))
	defer srv.Close()
	doh := newDoHClient(srv.Client())
	doh.urls = []string{srv.URL}
	ctx := context.Background()

	table := testASNTable(t)
	in := []string{"192.0.2.0/30", "192.0.2.7", "192.0.2.200", "www.example.com", "gone.example.com"}
	res, err := cluster(ctx, doh, table, in)
	require.NoError(t, err)
	require.Empty(t, res.Errors)
	require.Len(t, res.Items, 3, "%+v", res.Items)
	assert.Equal(t, AddressCluster{ASN: "AS64500", Org: "EXAMPLE - Example, Inc.", Country: "NL", Count: 5, Hosts: []string{"www.example.com"},
		IPs: []string{"192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.7"}}, res.Items[0])
	assert.Equal(t, []string{"192.0.2.200"}, res.Items[1].IPs)
	assert.Empty(t, res.Items[1].ASN, "nobody announces it")
	assert.Equal(t, "AS64501", res.Items[2].ASN)

	// A second run reads the copy on disk; one too old is replaced, and still
	// serves when the download fails.
	again := &asnTable{http: table.http, url: "http://127.0.0.1:1", path: table.path}
	ranges, err := again.load(ctx)
	require.NoError(t, err)
	assert.Len(t, ranges, 3)
	old := time.Now().Add(-2 * asnTableMaxAge)
	require.NoError(t, os.Chtimes(table.path, old, old))
	again.ranges = nil
	_, err = again.load(ctx)
	require.NoError(t, err)
	_, err = (&asnTable{http: table.http, url: "http://127.0.0.1:1"}).load(ctx)
	require.Error(t, err)

	edge, err := edges(ctx, doh, []string{"cdn.example.com", "192.0.2.7"})
	require.NoError(t, err)
	assert.Equal(t, []EdgeAddr{
		{Query: "cdn.example.com", IP: "104.16.0.1", Kind: edge.Items[0].Kind, Provider: "cloudflare"},
		{Query: "192.0.2.7", IP: "192.0.2.7", Kind: "none"},
	}, edge.Items)
	assert.True(t, edge.Items[0].Fronted())
	_, err = edges(ctx, doh, []string{"10.0.0.0/8"})
	require.ErrorContains(t, err, "smaller ranges")
	_, err = edges(ctx, doh, []string{"not a host"})
	require.Error(t, err)
}

func TestRangePrefixes(t *testing.T) {
	for _, tc := range [][]string{
		{"192.0.2.0", "192.0.2.255", "192.0.2.0/24"},
		{"192.0.2.1", "192.0.2.4", "192.0.2.1/32", "192.0.2.2/31", "192.0.2.4/32"},
		{"0.0.0.0", "255.255.255.255", "0.0.0.0/0"},
		{"2001:db8::", "2001:db8::ffff", "2001:db8::/112"},
	} {
		var got []string
		for _, p := range rangePrefixes(netip.MustParseAddr(tc[0]), netip.MustParseAddr(tc[1])) {
			got = append(got, p.String())
		}
		assert.Equal(t, tc[2:], got)
	}
}

// Domains are looked up side by side, but crt.sh gets one request at a time, and
// after an outage the next domain does not sit out the full round of retries.
func TestSubdomainsBatch(t *testing.T) {
	isolateConfig(t)
	var inFlight, calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if inFlight.Add(1) > 1 {
			t.Error("parallel crt.sh requests")
		}
		defer inFlight.Add(-1)
		calls.Add(1)
		time.Sleep(5 * time.Millisecond)
		if strings.HasSuffix(r.URL.Query().Get("q"), ".down.com") {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = fmt.Fprintf(w, `[{"name_value":"a%s"}]`, strings.TrimPrefix(r.URL.Query().Get("q"), "%"))
	}))
	defer srv.Close()
	ct := newCTClient(srv.Client())
	ct.crtShURL, ct.retryWait = srv.URL, time.Millisecond
	cfg, err := LoadToolConfig(ToolSubfinder, "")
	require.NoError(t, err)
	run := func(domains ...string) *Result[Host] {
		calls.Store(0)
		res, err := Subdomains(context.Background(), cfg, domains, SubdomainOptions{Sources: []string{"crtsh"}, ct: ct}, nil)
		require.NoError(t, err)
		return res
	}
	res := run("a.com", "b.com", "c.com", "d.com", "e.com", "f.com")
	assert.Len(t, res.Items, 6)
	assert.Empty(t, res.Errors)
	assert.EqualValues(t, 6, calls.Load(), "a complete answer needs no second search")

	res = run("down.com")
	assert.Len(t, res.Errors, 1)
	assert.EqualValues(t, crtShAttempts+crtShAttempts-1, calls.Load())
	run("x.down.com")
	assert.EqualValues(t, 2*(crtShAttempts-1), calls.Load())
	assert.Len(t, run("a.com").Items, 1)
	assert.False(t, ct.crtShFailing)
}

// A table cut off anywhere is refused, and one longer than a block keeps every
// line.
func TestParseASNTableBlocks(t *testing.T) {
	var lines, zipped bytes.Buffer
	n := 0
	for ; lines.Len() < asnTableBlock*5/2; n++ {
		a := netip.AddrFrom4([4]byte{byte(1 + n>>16), byte(n >> 8), byte(n), 0})
		_, _ = fmt.Fprintf(&lines, "%s\t%s\t%d\tZZ\tEXAMPLE-%d\n", a, a, 64496+n%7, n%7)
	}
	zw := gzip.NewWriter(&zipped)
	_, _ = zw.Write(lines.Bytes())
	require.NoError(t, zw.Close())

	ranges, err := parseASNTable(bytes.NewReader(zipped.Bytes()))
	require.NoError(t, err)
	assert.Len(t, ranges, n)
	assert.Equal(t, "AS64496", ranges[0].asn)
	assert.Equal(t, "EXAMPLE-0", ranges[0].org)
	for _, keep := range []int{zipped.Len() / 2, zipped.Len() - 4} {
		_, err = parseASNTable(bytes.NewReader(zipped.Bytes()[:keep]))
		require.Error(t, err)
	}
}
