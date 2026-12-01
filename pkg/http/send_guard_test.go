package http

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/core/egress"
	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/core/services"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/types"
)

func scopedRequester(t *testing.T, mode string, scope config.ScopeConfig, targets ...string) *Requester {
	t.Helper()
	opts := types.DefaultOptions()
	opts.Timeout = 3 * time.Second
	opts.RedirectMode = mode
	if err := network.Init(opts); err != nil {
		t.Fatalf("network.Init: %v", err)
	}
	svc := &services.Services{Options: opts, SendScope: config.NewScopeMatcher(scope, targets...)}
	svc.Egress = egress.New(egress.Config{})
	r, err := NewRequester(opts, svc)
	if err != nil {
		t.Fatalf("NewRequester: %v", err)
	}
	t.Cleanup(r.CloseIdleConnections)
	return r
}

func scopeWith(edit func(*config.ScopeConfig)) config.ScopeConfig {
	cfg := *config.DefaultScopeConfig()
	edit(&cfg)
	return cfg
}

// A target that redirects to a host outside the scope is stopped at the hop:
// the out-of-scope host gets nothing and the caller gets the 3xx, in the
// default in-scope mode.
func TestSendGuard_RedirectToOutOfScopeHostStoppedAtHop(t *testing.T) {
	var outHits atomic.Int64
	out := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outHits.Add(1) }))
	defer out.Close()
	outURL := strings.Replace(out.URL, "127.0.0.1", "localhost", 1)
	in := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outURL+"/elsewhere", http.StatusFound)
	}))
	defer in.Close()

	r := scopedRequester(t, RedirectModeInScope, scopeWith(func(c *config.ScopeConfig) {
		c.Host = config.ScopeRule{Include: []string{"127.0.0.1"}}
	}))
	rr, _ := httpmsg.GetRawRequestFromURL(in.URL + "/start")
	resp, _, err := r.Execute(rr, Options{NoClustering: true})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	defer resp.Close()
	if code := resp.Response().StatusCode; code != http.StatusFound {
		t.Errorf("status = %d, want the 302 itself", code)
	}
	if outHits.Load() != 0 {
		t.Errorf("out-of-scope hop host got %d requests, want 0", outHits.Load())
	}
}

// A redirect hop to a port scope.port refuses is stopped even under
// --redirect-mode any, which otherwise follows every host.
func TestSendGuard_AnyModeHopStillHeldToPortRule(t *testing.T) {
	var outHits atomic.Int64
	out := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outHits.Add(1) }))
	defer out.Close()
	in := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, out.URL+"/x", http.StatusFound)
	}))
	defer in.Close()
	inPort := strings.TrimPrefix(in.URL, "http://127.0.0.1:")

	r := scopedRequester(t, RedirectModeAny, scopeWith(func(c *config.ScopeConfig) {
		c.Port = config.ScopeRule{Include: []string{inPort}}
	}))
	rr, _ := httpmsg.GetRawRequestFromURL(in.URL + "/")
	resp, _, err := r.Execute(rr, Options{NoClustering: true})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	defer resp.Close()
	if outHits.Load() != 0 {
		t.Errorf("hop to an excluded port got %d requests, want 0", outHits.Load())
	}
}

// A request to a destination the scope refuses is not sent: the error is a
// ScopeRefusal matching ErrHostOutOfScope, and the server sees nothing.
func TestSendGuard_RequestRefusedBeforeSend(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()

	r := scopedRequester(t, RedirectModeInScope, scopeWith(func(c *config.ScopeConfig) {
		c.Host = config.ScopeRule{Include: []string{"*.example.com"}}
	}))
	rr, _ := httpmsg.GetRawRequestFromURL(srv.URL + "/")
	for _, raw := range []bool{false, true} {
		_, _, err := r.Execute(rr, Options{NoClustering: true, RawRequest: raw})
		var refusal *ScopeRefusal
		if !errors.As(err, &refusal) || !errors.Is(err, ErrHostOutOfScope) {
			t.Fatalf("raw=%v: err = %v, want a ScopeRefusal", raw, err)
		}
		if refusal.Rule != config.ScopeRuleHostInclude {
			t.Errorf("raw=%v: rule = %q", raw, refusal.Rule)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("refused destination got %d requests", hits.Load())
	}
}

// A loopback lab named as the CLI target is reached.
func TestSendGuard_LoopbackTargetNamedInScope(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	r := scopedRequester(t, RedirectModeInScope, *config.DefaultScopeConfig(), srv.URL)
	rr, _ := httpmsg.GetRawRequestFromURL(srv.URL + "/")
	resp, _, err := r.Execute(rr, Options{NoClustering: true})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	resp.Close()
	if hits.Load() != 1 {
		t.Errorf("hits = %d, want 1", hits.Load())
	}
}

// The instance-metadata address is refused at the hop in every mode without an
// explicit scope entry; judged without any network traffic.
func TestSendGuard_MetadataHopRefusedWithoutRule(t *testing.T) {
	guard := newSendGuard(&services.Services{SendScope: config.NewScopeMatcher(*config.DefaultScopeConfig())}, nil)
	origin, _ := http.NewRequest(http.MethodGet, "http://a.example.com/start", nil)
	for _, loc := range []string{"http://169.254.169.254/latest/meta-data/", "http://metadata.google.internal/computeMetadata/v1/", "http://[fd00:ec2::254]/"} {
		hop, _ := http.NewRequest(http.MethodGet, loc, nil)
		if err := makeScopedRedirectFunc(RedirectModeAny, 10, guard, nil)(hop, []*http.Request{origin}); !errors.Is(err, http.ErrUseLastResponse) {
			t.Errorf("hop to %s followed (err %v)", loc, err)
		}
	}
	lifted := newSendGuard(&services.Services{SendScope: config.NewScopeMatcher(scopeWith(func(c *config.ScopeConfig) {
		c.CIDR = config.ScopeRule{Include: []string{"169.254.169.254"}}
	}))}, nil)
	hop, _ := http.NewRequest(http.MethodGet, "http://169.254.169.254/", nil)
	if err := makeScopedRedirectFunc(RedirectModeAny, 10, lifted, nil)(hop, []*http.Request{origin}); err != nil {
		t.Errorf("hop with an explicit CIDR entry refused: %v", err)
	}
}

// A name is judged on the addresses it resolves to: an in-scope name resolving
// to a private address no rule names is refused; to the metadata address,
// refused under any scope. The resolver is consulted once per name.
func TestSendGuard_ResolvedAddressesJudged(t *testing.T) {
	var lookups atomic.Int64
	resolve := func(host string) []netip.Addr {
		lookups.Add(1)
		switch host {
		case "intranet.example.com":
			return []netip.Addr{netip.MustParseAddr("10.1.2.3")}
		case "rebind.example.com":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}
	}
	g := newSendGuard(&services.Services{SendScope: config.NewScopeMatcher(scopeWith(func(c *config.ScopeConfig) {
		c.Host = config.ScopeRule{Include: []string{"*.example.com"}}
	}))}, resolve)
	u, _ := url.Parse("https://intranet.example.com/")
	var refusal *ScopeRefusal
	if err := g.checkURL(u, true); !errors.As(err, &refusal) || refusal.Rule != config.ScopeRulePrivateAddress || refusal.Port != 443 {
		t.Fatalf("private resolution: %v", err)
	}
	_ = g.checkURL(u, true)
	if err := g.check("rebind.example.com", 80, "/", true); !errors.As(err, &refusal) || refusal.Rule != config.ScopeRuleMetadataAddress {
		t.Fatalf("metadata resolution: %v", err)
	}
	if err := g.check("www.example.com", 443, "/", true); err != nil {
		t.Fatalf("public resolution refused: %v", err)
	}
	if lookups.Load() != 3 {
		t.Errorf("lookups = %d, want one per name (3)", lookups.Load())
	}
}

// absoluteFormRequest builds a request whose line is in absolute form, with the
// Service given explicitly so a test does not depend on how a Host header is
// parsed.
func absoluteFormRequest(t *testing.T, svcHost string, svcPort int, target string) *httpmsg.HttpRequestResponse {
	t.Helper()
	svc, err := httpmsg.NewService(svcHost, svcPort, "http")
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	raw := "GET " + target + " HTTP/1.1\r\nHost: " + svcHost + "\r\n\r\n"
	return httpmsg.NewHttpRequestResponse(httpmsg.NewHttpRequestWithService(svc, []byte(raw)), nil)
}

// An absolute-form request line is dialed at the URL it names, so that URL is
// what the scope judges: an in-scope Service does not carry a request to an
// out-of-scope host on the line.
func TestSendGuard_AbsoluteFormJudgedByDialedHost(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()

	r := scopedRequester(t, RedirectModeInScope, scopeWith(func(c *config.ScopeConfig) {
		c.Host = config.ScopeRule{Include: []string{"allowed.example"}}
	}))
	rr := absoluteFormRequest(t, "allowed.example", 80, srv.URL+"/x")
	for _, raw := range []bool{false, true} {
		resp, _, err := r.Execute(rr, Options{NoClustering: true, RawRequest: raw})
		if resp != nil {
			resp.Close()
		}
		var refusal *ScopeRefusal
		if !errors.As(err, &refusal) || !errors.Is(err, ErrHostOutOfScope) {
			t.Errorf("raw=%v: err = %v, want a ScopeRefusal", raw, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("out-of-scope host on the request line got %d requests, want 0", hits.Load())
	}
}

// serverHostPort splits an httptest server URL into the host and port a
// Service for it carries.
func serverHostPort(t *testing.T, rawURL string) (string, int) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("port of %q: %v", rawURL, err)
	}
	return u.Hostname(), port
}

// An absolute-form request whose line and Service name the same destination
// is sent as before, to the path the line carries.
func TestSendGuard_AbsoluteFormAgreeingWithServiceIsSent(t *testing.T) {
	var hits atomic.Int64
	var gotPath atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotPath.Store(r.URL.Path)
	}))
	defer srv.Close()
	host, port := serverHostPort(t, srv.URL)

	r := scopedRequester(t, RedirectModeInScope, *config.DefaultScopeConfig(), srv.URL)
	rr := absoluteFormRequest(t, host, port, srv.URL+"/ok")
	resp, _, err := r.Execute(rr, Options{NoClustering: true})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	resp.Close()
	if hits.Load() != 1 {
		t.Fatalf("hits = %d, want 1", hits.Load())
	}
	if p, _ := gotPath.Load().(string); p != "/ok" {
		t.Errorf("server saw path %q, want /ok", p)
	}
}

// The path rules see the origin-form path of an absolute-form request line,
// not the whole URL, so a path exclusion applies to it.
func TestSendGuard_AbsoluteFormPathRuleApplies(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	host, port := serverHostPort(t, srv.URL)

	r := scopedRequester(t, RedirectModeInScope, scopeWith(func(c *config.ScopeConfig) {
		c.Path = config.ScopeRule{Exclude: []string{"/admin/*"}}
	}), srv.URL)
	rr := absoluteFormRequest(t, host, port, srv.URL+"/admin/x")
	resp, _, err := r.Execute(rr, Options{NoClustering: true})
	if resp != nil {
		resp.Close()
	}
	var refusal *ScopeRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("err = %v, want a ScopeRefusal", err)
	}
	if refusal.Rule != config.ScopeRulePathExclude {
		t.Errorf("rule = %q, want %q", refusal.Rule, config.ScopeRulePathExclude)
	}
	if hits.Load() != 0 {
		t.Errorf("excluded path got %d requests, want 0", hits.Load())
	}
}

// dialTargetOf is the Service for an origin-form request line and the URL on
// the line for an absolute-form one; judged without any network traffic.
func TestDialTargetOf(t *testing.T) {
	origin, err := httpmsg.GetRawRequestFromURL("http://svc.example:8080/p?q=1")
	if err != nil {
		t.Fatalf("GetRawRequestFromURL: %v", err)
	}
	tests := []struct {
		name string
		rr   *httpmsg.HttpRequestResponse
		want dialTarget
	}{
		{
			name: "origin form is the Service",
			rr:   origin,
			want: dialTarget{host: "svc.example", port: 8080, path: "/p?q=1"},
		},
		{
			name: "absolute form naming another host",
			rr:   absoluteFormRequest(t, "svc.example", 80, "http://other.example/a?b=1"),
			want: dialTarget{host: "other.example", port: 80, path: "/a?b=1"},
		},
		{
			name: "absolute https form without a path",
			rr:   absoluteFormRequest(t, "svc.example", 80, "https://other.example"),
			want: dialTarget{host: "other.example", port: 443, path: "/"},
		},
		{
			name: "absolute form agreeing with the Service keeps its spelling",
			rr:   absoluteFormRequest(t, "svc.example", 80, "http://SVC.example:80/x"),
			want: dialTarget{host: "svc.example", port: 80, path: "/x"},
		},
		{
			name: "absolute form naming another port",
			rr:   absoluteFormRequest(t, "svc.example", 80, "http://svc.example:8081/x"),
			want: dialTarget{host: "svc.example", port: 8081, path: "/x"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := dialTargetOf(tt.rr); got != tt.want {
				t.Errorf("dialTargetOf = %+v, want %+v", got, tt.want)
			}
		})
	}
}
