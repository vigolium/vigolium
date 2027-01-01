package runner

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/core/egress"
	"github.com/vigolium/vigolium/pkg/core/services"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/portsweep"
	"github.com/vigolium/vigolium/pkg/types"
	"github.com/vigolium/vigolium/pkg/work"
)

func answerFrom(t *testing.T, target, final, header, body string) (*work.WorkItem, *httpmsg.HttpRequestResponse) {
	t.Helper()
	asked, err := httpmsg.GetRawRequestFromURL(target)
	if err != nil {
		t.Fatal(err)
	}
	got, err := httpmsg.GetRawRequestFromURL(final)
	if err != nil {
		t.Fatal(err)
	}
	return &work.WorkItem{Request: asked}, got.WithResponse(httpmsg.NewHttpResponse([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n" + header + "\r\n" + body)))
}

// The https side is asked, once, unless the http answer led to it.
func TestProbeExtrasPairs(t *testing.T) {
	x := newProbeExtras()
	targets := []string{"http://a.acme.test", "http://b.acme.test/app", "http://c.acme.test", "http://d.acme.test:81", "http://e.acme.test", "https://e.acme.test/"}
	guessed := map[string]struct{}{}
	for _, tg := range targets[:5] {
		guessed[tg] = struct{}{}
	}
	x.pairTargets(targets, guessed)
	x.pair("http://203.0.113.9", "https://203.0.113.9", true)

	x.Observe(answerFrom(t, "http://a.acme.test", "https://www.acme.test/", "", ""))
	x.Observe(answerFrom(t, "http://b.acme.test/app", "http://b.acme.test/app", "", ""))
	x.Observe(answerFrom(t, "http://c.acme.test", "https://elsewhere.test/", "", ""))
	x.Observe(answerFrom(t, "http://203.0.113.9", "http://203.0.113.9/", "", ""))

	want := map[string]schemePair{
		"http://b.acme.test/app": {"https://b.acme.test/app", false},
		"http://c.acme.test/":    {"https://c.acme.test", false},
		"http://203.0.113.9":     {"https://203.0.113.9", true},
	}
	for _, target := range append(targets, "http://c.acme.test/", "http://203.0.113.9") {
		got, _ := x.takePair(target)
		if target == "http://c.acme.test" { // the same page as with the slash
			if got != want["http://c.acme.test/"] {
				t.Errorf("%s: %+v", target, got)
			}
			delete(want, "http://c.acme.test/")
			continue
		}
		if got != want[target] {
			t.Errorf("%s: got %+v, want %+v", target, got, want[target])
		}
	}
	if again, ok := x.takePair("http://b.acme.test/app"); ok {
		t.Errorf("asked twice: %+v", again)
	}
	if got, want := x.takeLanded(), []string{"https://www.acme.test", "https://elsewhere.test"}; !slices.Equal(got, want) {
		t.Errorf("landed = %v, want %v", got, want)
	}
}

func TestPolicyHosts(t *testing.T) {
	x := newProbeExtras()
	header := "Content-Security-Policy: default-src 'self' https: data: blob:; script-src https://API.acme.test:443/x/ *.cdn.acme.co.uk 'nonce-abc' * localhost 10.0.0.1 wss://ws.acme.test?q\r\n" +
		"content-security-policy-report-only: img-src api.acme.test\r\n"
	body := `<html><head><META content='font-src fonts.other.test' http-equiv="Content-Security-Policy"></head>`
	x.Observe(answerFrom(t, "https://a.acme.test", "https://a.acme.test/", header, body))
	obs := x.observations(true)
	if len(obs) != 1 || obs[0].Hostname != "a.acme.test" || obs[0].Port != 443 {
		t.Fatalf("observations = %+v", obs)
	}
	want := &database.CSPHosts{Domains: []string{"acme.co.uk", "acme.test", "other.test"},
		FQDNs: []string{"api.acme.test", "fonts.other.test", "ws.acme.test"}}
	if !reflect.DeepEqual(obs[0].CSP, want) {
		t.Errorf("csp = %+v, want %+v", obs[0].CSP, want)
	}
}

// Nothing outside scope is admitted, and a scope that names no host does not
// turn a shared certificate into targets.
func TestAdmitNames(t *testing.T) {
	targets := []string{"www.acme.test"}
	have := map[string]bool{"www.acme.test": true}
	mentioned := []string{"*.acme.test", "WWW.acme.test", "api.acme.test", "api.acme.test.", "dev.acme.test", "10.0.0.1", "shop.other.test", "x", "a b.acme.test"}

	balanced := config.DefaultScopeConfig()
	excluded := config.DefaultScopeConfig()
	excluded.Host.Exclude = []string{"dev.acme.test"}
	all := config.DefaultScopeConfig()
	all.CLIOriginMode = "all"
	strict := config.DefaultScopeConfig()
	strict.CLIOriginMode = "strict"
	for _, tc := range []struct {
		name    string
		scope   *config.ScopeConfig
		want    []string
		outside int
	}{
		{"balanced", balanced, []string{"api.acme.test", "dev.acme.test"}, 1},
		{"excluded", excluded, []string{"api.acme.test"}, 2},
		{"all", all, []string{"api.acme.test", "dev.acme.test"}, 1},
		{"strict", strict, nil, 3},
	} {
		names, outside := admitNames(config.NewScopeMatcher(*tc.scope, "https://www.acme.test"), mentioned, have, targets)
		if !slices.Equal(names, tc.want) || outside != tc.outside {
			t.Errorf("%s: %v, %d outside; want %v, %d", tc.name, names, outside, tc.want, tc.outside)
		}
	}
}

func TestTopOrigins(t *testing.T) {
	page := func(host string, status int, title string, remarks ...string) *database.HTTPRecord {
		return &database.HTTPRecord{Scheme: "https", Hostname: host, Port: 443, StatusCode: status, ResponseShape: title, Remarks: remarks}
	}
	pages := []*database.HTTPRecord{
		page("waf.test", 403, "Denied", "blocked:cloudflare"),
		page("moved.test", 302, ""),
		page("a.test", 200, "Jenkins"),
		page("a.test", 200, "Other page of a"),
		page("b.test", 200, "Jenkins"),
		page("moved.test", 200, "App"),
		page("c.test", 200, "Grafana"),
	}
	origins, blocked, repeated := topOrigins(pages, 2)
	var got []string
	for _, o := range origins {
		got = append(got, o.baseURL)
	}
	if want := []string{"https://a.test", "https://moved.test"}; !slices.Equal(got, want) || blocked != 1 || repeated != 1 {
		t.Errorf("got %v blocked=%d repeated=%d, want %v 1 1", got, blocked, repeated, want)
	}
}

func portTestRunner(ports string, targets, assumed []string) (*Runner, *phaseInfra) {
	opts := &types.Options{Targets: targets, ProbePorts: ports, ProbeBothSchemes: true, Silent: true,
		TargetsSchemeAssumed: map[string]struct{}{}}
	for _, t := range assumed {
		opts.TargetsSchemeAssumed[t] = struct{}{}
	}
	return &Runner{options: opts}, &phaseInfra{svc: &services.Services{}, scopeMatcher: config.NewScopeMatcher(*config.DefaultScopeConfig(), targets...)}
}

func listenOn(t *testing.T, addr string, h http.Handler, tls bool) int {
	t.Helper()
	ln, err := net.Listen("tcp", addr+":0")
	if err != nil {
		t.Skipf("listen on %s: %v", addr, err)
	}
	srv := httptest.NewUnstartedServer(h)
	_ = srv.Listener.Close()
	srv.Listener = ln
	if tls {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return ln.Addr().(*net.TCPAddr).Port
}

// Each open port becomes one target, with the scheme it speaks; a target typed
// with a scheme stays as typed.
func TestExpandProbePorts(t *testing.T) {
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("x")) })
	plain := listenOn(t, "127.0.0.2", page, false)
	secure := listenOn(t, "127.0.0.2", page, true)
	list := "https:" + strconv.Itoa(secure) + "," + strconv.Itoa(plain) + ",1"
	typed := "http://127.0.0.2:" + strconv.Itoa(plain) + "/"
	r, infra := portTestRunner(list, []string{"http://127.0.0.2/app", typed, "http://127.0.0.3"}, []string{"http://127.0.0.2/app", "http://127.0.0.3"})
	sweep, err := r.probeSweepTargets(context.Background(), infra, 4, newProbeExtras())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{typed, "https://127.0.0.2:" + strconv.Itoa(secure) + "/app", "http://127.0.0.2:" + strconv.Itoa(plain) + "/app"}
	if !slices.Equal(sweep.urls, want) || len(sweep.dead) != 1 {
		t.Errorf("got %+v, want %v", sweep, want)
	}

	r.options.ProbePorts = "nope"
	if _, err := r.probeSweepTargets(context.Background(), infra, 4, newProbeExtras()); err == nil {
		t.Error("a bad port list is an error")
	}
}

// Scope decides before any connect: a refused port or host is never dialed.
func TestExpandProbePortsScope(t *testing.T) {
	var hits sync.Map
	port := listenOn(t, "127.0.0.4", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Store("hit", true) }), false)
	r, infra := portTestRunner(strconv.Itoa(port), []string{"http://127.0.0.4"}, []string{"http://127.0.0.4"})
	scope := config.DefaultScopeConfig()
	scope.Port.Exclude = []string{strconv.Itoa(port)}
	infra.scopeMatcher = config.NewScopeMatcher(*scope, r.options.Targets...)
	sweep, err := r.probeSweepTargets(context.Background(), infra, 4, newProbeExtras())
	if err != nil || len(sweep.urls) != 0 || len(sweep.dead) != 1 {
		t.Errorf("excluded port: %+v, %v", sweep, err)
	}
	if scopeAdmitsAddr(infra.scopeMatcher, "name.acme.test", "10.0.0.1") || scopeAdmitsAddr(infra.scopeMatcher, "name.acme.test", "169.254.169.254") {
		t.Error("a name that resolves into a private range is not contacted")
	}
}

// Connects stay within the pool, go round the addresses port by port, are asked
// once per address and stop at the request budget.
func TestConnectPorts(t *testing.T) {
	hosts := []*portHost{{name: "a", addr: "127.0.0.1"}, {name: "b", addr: "127.0.0.1"}, {name: "c", addr: "127.0.0.2"}, {name: "gone"}}
	ask := portConnects(hosts, []portsweep.PortSpec{{Port: 1}, {Port: 2}})
	if want := []hostPort{{"127.0.0.1", 1}, {"127.0.0.2", 1}, {"127.0.0.1", 2}, {"127.0.0.2", 2}}; !slices.Equal(ask, want) {
		t.Errorf("ask = %v, want %v", ask, want)
	}
	gate := egress.New(egress.Config{}).WithBudget(egress.NewBudget(3, 0))
	open, silent, notAsked := connectPorts(context.Background(), gate, ask)
	if len(open) != 0 || silent != 0 || notAsked != 1 || gate.Sent() != 3 {
		t.Errorf("open=%v silent=%d notAsked=%d sent=%d", open, silent, notAsked, gate.Sent())
	}
}

func TestConnectTimeout(t *testing.T) {
	if got := connectTimeout(0); got != probePortConnectTimeout {
		t.Errorf("unknown round trip: %s", got)
	}
	if got := connectTimeout(20 * time.Millisecond); got != 1090*time.Millisecond {
		t.Errorf("20ms: %s", got)
	}
	if got := connectTimeout(time.Second); got != probePortConnectTimeout {
		t.Errorf("slow: %s", got)
	}
}

func TestProbeOnlyDefaultsBothSchemes(t *testing.T) {
	opts := &types.Options{OnlyPhase: "probe", ProbeNames: true}
	if err := ApplyNativePhaseSelection(opts, nil); err != nil {
		t.Fatal(err)
	}
	if !opts.ProbeBothSchemes || !opts.TLSProbe {
		t.Errorf("both schemes = %v, tls = %v", opts.ProbeBothSchemes, opts.TLSProbe)
	}
	opts = &types.Options{OnlyPhase: "probe", ProbeBothSchemesSet: true}
	if err := ApplyNativePhaseSelection(opts, nil); err != nil {
		t.Fatal(err)
	}
	if opts.ProbeBothSchemes {
		t.Error("--both-schemes=false was overridden")
	}
}

// TestListeningSharedAddress: names on one address settle its port once.
func TestListeningSharedAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	old := sweepLookup
	sweepLookup = func(context.Context, string) (a, aaaa, cname []string) { return []string{"127.0.0.1"}, nil, nil }
	defer func() { sweepLookup = old }()

	r, infra := portTestRunner("", []string{"http://a.test", "http://b.test", "http://c.test"}, nil)
	ports := portsweep.NewPortMemo()
	gate := r.probeConnectGate(infra)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	for _, name := range []string{"a", "b", "c"} {
		if !r.listening(t.Context(), infra, gate, ports, "https://"+name+".test:"+port) {
			t.Errorf("%s.test: port reported closed", name)
		}
	}
	if n := accepted.Load(); n != 1 {
		t.Errorf("%d connects for one address and port, want 1", n)
	}
}

func TestPairKey(t *testing.T) {
	if !strings.HasPrefix(pairKey("http://A:80"), "a ") || pairKey("http://a:81") != "" || pairKey("https://a") != "" {
		t.Error("pairKey")
	}
}
