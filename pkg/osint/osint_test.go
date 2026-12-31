package osint

import (
	"context"
	"fmt"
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
	for _, k := range []string{"SUBFINDER_CONFIG", "SUBFINDER_PROVIDER_CONFIG", "SHODAN_API_KEY", "GITHUB_API_KEY", "VIRUSTOTAL_API_KEY", "FOFA_EMAIL", "FOFA_KEY"} {
		t.Setenv(k, "")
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
	assert.Equal(t, []string{sourceCertSpotter, sourceCRTSh}, p.native)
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
	for _, h := range res.Hosts {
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
	hosts, errs := db.Lookup(context.Background(), addrs, nil)
	require.Len(t, hosts, 1)
	assert.Equal(t, []int{80, 443}, hosts[0].Ports)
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
	assert.ElementsMatch(t, []string{"203.0.113.0/24", "AS64500"}, values)

	_, err = c.Networks(ctx, []string{"Example"}, []string{"ipinfo"})
	require.Error(t, err)
	_, err = c.Networks(ctx, []string{"AS1"}, []string{"nope"})
	require.ErrorContains(t, err, "unknown source")
}

const builtwithPage = `<html><h1>example.com Website Relationship Profile</h1><table>
<tr id="related-other.test"><td><a href="/relationships/other.test">other.test</a></td></tr>
<tr><td><table><tr><td><a href="/relationships/tag/UA-111">UA-111</a></td></tr></table></td></tr>
<tr id="related-www.example.com"><td></td></tr><tr><td></td></tr></table></html>`

const viewdnsPage = `<table><tr><td><table border="1"><tr><td>Domain Name</td><td>Creation Date</td></tr>
<tr><td>other.test</td><td>2020-01-01</td></tr><tr><td>third.test</td><td>2021-01-01</td></tr></table></td></tr></table>`

func TestRelated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/spotter":
			if r.URL.Query().Get("after") == "" {
				_, _ = fmt.Fprint(w, `[{"id":"1","dns_names":["*.other.test","api.example.com"]}]`)
				return
			}
			_, _ = fmt.Fprint(w, `[]`)
		case r.URL.Path == "/crt":
			assert.Equal(t, "Example Inc", r.URL.Query().Get("O"))
			_, _ = fmt.Fprint(w, `[{"common_name":"org.test","name_value":"Example Inc"}]`)
		case strings.HasPrefix(r.URL.Path, "/bw/"):
			_, _ = fmt.Fprint(w, builtwithPage)
		case r.URL.Path == "/viewdns":
			_, _ = fmt.Fprint(w, viewdnsPage)
		case r.URL.Path == "/viewdns-api":
			_, _ = fmt.Fprintf(w, `{"response":{"total_pages":"2","matches":[{"domain":"p%s.test"}]}}`, r.URL.Query().Get("page"))
		}
	}))
	defer srv.Close()
	t.Setenv(ViewDNSKeyEnv, "")
	c := NewRelatedClient(srv.Client(), plainPages(srv))
	c.ct.crtShURL, c.ct.certSpotterURL = srv.URL+"/crt", srv.URL+"/spotter"
	c.builtwithURL, c.viewdnsURL, c.viewdnsAPIURL = srv.URL+"/bw/", srv.URL+"/viewdns", srv.URL+"/viewdns-api"
	ctx := context.Background()

	res, err := c.Related(ctx, []string{"example.com"}, nil)
	require.NoError(t, err)
	require.Empty(t, res.Errors)
	require.Len(t, res.Items, 2, "the queried domain's own hosts are left out: %+v", res.Items)
	assert.Equal(t, RelatedDomain{Domain: "other.test", Query: "example.com", Sources: []string{"builtwith", "certs", "whois"},
		Evidence: []string{"UA-111", "shared certificate", "whois"}}, res.Items[0])
	assert.Equal(t, "third.test", res.Items[1].Domain)

	res, err = c.Related(ctx, []string{"Example Inc"}, []string{"certs"})
	require.NoError(t, err)
	require.Len(t, res.Items, 1)
	assert.Equal(t, "org.test", res.Items[0].Domain)

	c.viewdnsKey = "secret-viewdns"
	res, err = c.Related(ctx, []string{"example.com"}, []string{"whois"})
	require.NoError(t, err)
	assert.Len(t, res.Items, 2, "both API pages")

	_, err = c.Related(ctx, []string{"Example Inc"}, []string{"builtwith"})
	require.Error(t, err)
}

func TestCodeSearch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/search":
			if r.URL.Query().Get("page") != "1" {
				_, _ = fmt.Fprint(w, `{"hits":{"total":2,"hits":[]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"hits":{"total":2,"hits":[
				{"repo":{"raw":"o/r"},"branch":{"raw":"main"},"path":{"raw":"a b.txt"},"content":{"snippet":"<table><tr><td><pre>host = <mark>example.com</mark></pre></td></tr></table>"}},
				{"repo":"o/s","branch":"dev","path":"c.go","content":{"snippet":""}}]}}`)
		case "/search/code":
			assert.Equal(t, "Bearer tok-0123456789", r.Header.Get("Authorization"))
			assert.Equal(t, `"example.com"`, r.URL.Query().Get("q"))
			_, _ = fmt.Fprint(w, `{"items":[{"path":"x.env","html_url":"https://github.com/o/r/blob/1/x.env","repository":{"full_name":"o/r"},"text_matches":[{"fragment":"example.com"}]}]}`)
		}
	}))
	defer srv.Close()
	c := NewCodeClient(srv.Client(), plainPages(srv), []string{"tok-0123456789"})
	c.grepappURL, c.githubURL, c.pageWait = srv.URL, srv.URL, time.Millisecond
	res, err := c.CodeSearch(context.Background(), []string{"example.com"}, nil, 3)
	require.NoError(t, err)
	require.Empty(t, res.Errors)
	require.Len(t, res.Items, 3)
	assert.Equal(t, "https://github.com/o/r/blob/main/a%20b.txt", res.Items[0].URL)
	assert.Equal(t, "host = example.com", res.Items[0].Snippet)

	c.tokens = nil
	res, err = c.CodeSearch(context.Background(), []string{"example.com"}, []string{"github"}, 1)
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
