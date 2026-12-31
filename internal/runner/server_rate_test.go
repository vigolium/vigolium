package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/time/rate"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/core/network"
	vighttp "github.com/vigolium/vigolium/pkg/http"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/types"
)

// Every way to choose a rate keeps one limit for the whole scan.
func TestDefaultRateAppliesPerServer(t *testing.T) {
	for name, tc := range map[string]struct {
		explicit  ExplicitPace
		rate      int // the flag's value; 0 leaves the default
		config    func(*config.ScanningPaceConfig)
		strategy  string
		proxy     string
		env       map[string]string
		wantRate  int
		wantTotal int
	}{
		"nothing chosen":           {wantRate: 100, wantTotal: 500},
		"balanced strategy":        {strategy: "balanced", wantRate: 100, wantTotal: 500},
		"flag, default's number":   {explicit: ExplicitPace{RateLimit: true}, rate: 100, wantRate: 100},
		"flag":                     {explicit: ExplicitPace{RateLimit: true}, rate: 40, wantRate: 40},
		"config, default's number": {config: func(c *config.ScanningPaceConfig) { c.RateLimitChosen = true }, wantRate: 100},
		"strategy with a ceiling":  {strategy: "lite", wantRate: 20},
		"--proxy":                  {proxy: "http://127.0.0.1:8080", wantRate: 100},
		"proxy variable":           {env: map[string]string{"HTTPS_PROXY": "http://127.0.0.1:8080"}, wantRate: 100},
		"ceiling variable":         {env: map[string]string{config.RateCeilingEnv: "150"}, wantRate: 100, wantTotal: 150},
		"ceiling at the default":   {env: map[string]string{config.RateCeilingEnv: "100"}, wantRate: 100},
		"ceiling below it":         {env: map[string]string{config.RateCeilingEnv: "30"}, wantRate: 30},
	} {
		t.Run(name, func(t *testing.T) {
			clearProxyEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			settings, opts := config.DefaultSettings(), types.DefaultOptions()
			opts.ProxyURL = tc.proxy
			if tc.rate > 0 {
				opts.RateLimit = tc.rate
			}
			if tc.config != nil {
				tc.config(&settings.ScanningPace)
			}
			if _, err := ApplyScanStrategy(settings, opts, StrategyRequest{Name: tc.strategy, Explicit: tc.explicit}); err != nil {
				t.Fatal(err)
			}
			if err := ApplyScanPace(settings, opts, tc.explicit); err != nil {
				t.Fatal(err)
			}
			all, servers := buildScanRateLimiters(opts)
			want := tc.wantRate
			if tc.wantTotal > 0 {
				want = tc.wantTotal
			}
			if all.Limit() != rate.Limit(want) || (servers != nil) != (tc.wantTotal > 0) {
				t.Errorf("scan limit %v, per server %v; want %d, %v", all.Limit(), servers != nil, want, tc.wantTotal > 0)
			}
			if all.Burst() != tc.wantRate {
				t.Errorf("burst %d, want %d", all.Burst(), tc.wantRate)
			}
		})
	}
}

func TestServerAddrs(t *testing.T) {
	opts := types.DefaultOptions()
	if err := network.Init(opts); err != nil {
		t.Fatal(err)
	}
	defer network.Close()
	addrsOf := newServerAddrs()
	for host, want := range map[string]string{
		"10.1.2.3":             "10.1.2.3",
		"::ffff:10.1.2.3":      "10.1.2.3",
		"[fd00::1]":            "fd00::1",
		"0.0.0.0":              "127.0.0.1",
		"8.8.4.4":              "cdn",
		"104.16.1.1":           "cdn", // Cloudflare
		"151.101.1.69":         "cdn", // Fastly
		"192.0.2.7":            "192.0.2.7",
		"":                     "",
		"no-such-name.invalid": "",
	} {
		if got := strings.Join(addrsOf(context.Background(), host), ","); got != want {
			t.Errorf("addresses of %q = %q, want %q", host, got, want)
		}
	}
	a, b := addrsOf(context.Background(), "localhost"), addrsOf(context.Background(), "LOCALHOST")
	if len(a) == 0 || strings.Join(a, ",") != strings.Join(b, ",") {
		t.Errorf("localhost = %v, LOCALHOST = %v, want the same address", a, b)
	}
}

// The scan's requester takes the server's token for every attempt, and a
// redirect hop takes one of the server it goes to.
func TestRequesterPacedPerServer(t *testing.T) {
	clearProxyEnv(t)
	var hops atomic.Int64
	to := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hops.Add(1) }))
	defer to.Close()
	from := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, to.URL, http.StatusFound)
	}))
	defer from.Close()

	opts := types.DefaultOptions()
	opts.Silent = true
	opts.FollowRedirects = true
	opts.Targets = []string{from.URL, to.URL}
	settings := paceSettings(func(*config.ScanningPaceConfig) {})
	if err := ApplyScanPace(settings, opts, ExplicitPace{}); err != nil {
		t.Fatal(err)
	}
	if err := network.Init(opts); err != nil {
		t.Fatal(err)
	}
	r := &Runner{options: opts, settings: settings}
	infra, err := r.buildInfrastructure(context.Background(), NativeScanPlan{})
	if err != nil {
		t.Fatal(err)
	}
	defer infra.Close()
	if infra.svc.ServerRates == nil || infra.svc.EgressGate() != infra.svc.Egress {
		t.Fatal("the scan's gate does not pace per server")
	}
	in, err := httpmsg.GetRawRequestFromURL(from.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp, _, err := infra.httpRequester.Execute(in, vighttp.Options{NoClustering: true})
	if err != nil {
		t.Fatal(err)
	}
	resp.Close()
	if hops.Load() != 1 || infra.svc.Egress.Sent() != 2 {
		t.Errorf("hops %d, attempts %d; want 1 and 2", hops.Load(), infra.svc.Egress.Sent())
	}
}

func TestPlanRate(t *testing.T) {
	clearProxyEnv(t)
	opts := &types.Options{RateLimit: 100, RateLimitPerServer: true}
	many := []string{"http://a/1", "http://b/", "http://c/", "http://d/", "http://e/", "http://f/"}
	for _, tc := range []struct {
		targets []string
		want    int64
	}{
		{[]string{"http://a/1", "http://A/2"}, 100},
		{many[:3], 300},
		{many, 500},
		{nil, 500},
	} {
		if got := planRate(opts, tc.targets); got != tc.want {
			t.Errorf("planRate(%v) = %d, want %d", tc.targets, got, tc.want)
		}
	}
	if got := planRate(&types.Options{RateLimit: 100}, many); got != 100 {
		t.Errorf("a chosen rate over 6 hosts plans at %d, want 100", got)
	}
}
