package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func h2ProbeFlagsReset(t *testing.T) {
	t.Helper()
	saved := struct {
		target, method, data string
		headers              []string
		cl                   int64
		open, verify, h2c    bool
		chunk                int
		timeout              time.Duration
		json                 bool
		direct               bool
		proxy                string
	}{kitH2ProbeTarget, kitH2ProbeMethod, kitH2ProbeData, kitH2ProbeHeaders, kitH2ProbeContentLength,
		kitH2ProbeOpenStream, kitH2ProbeVerifyTLS, kitH2ProbeCleartext, kitH2ProbeChunkSize, kitH2ProbeTimeout, globalJSON,
		kitH2ProbeDirect, globalProxy}
	t.Cleanup(func() {
		kitH2ProbeTarget, kitH2ProbeMethod, kitH2ProbeData, kitH2ProbeHeaders = saved.target, saved.method, saved.data, saved.headers
		kitH2ProbeContentLength, kitH2ProbeOpenStream, kitH2ProbeVerifyTLS = saved.cl, saved.open, saved.verify
		kitH2ProbeCleartext, kitH2ProbeChunkSize, kitH2ProbeTimeout, globalJSON = saved.h2c, saved.chunk, saved.timeout, saved.json
		kitH2ProbeDirect, globalProxy = saved.direct, saved.proxy
		jsonResultEmitted = false
	})
	// No test inherits a proxy from the developer's shell: the probe refuses
	// under any configured proxy.
	kitH2ProbeDirect, globalProxy = false, ""
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
		"NO_PROXY", "no_proxy", "VIGOLIUM_PROXY"} {
		t.Setenv(k, "")
	}
}

// A configured proxy the probe cannot use is a usage error naming --direct,
// with the proxy's password masked; NO_PROXY exempts the target as it does for
// every other sender. Nothing is dialed before the refusal.
func TestKitH2Probe_RefusesAConfiguredProxy(t *testing.T) {
	h2ProbeFlagsReset(t)
	prevIgnore := kitH2ProbeIgnoreScope
	t.Cleanup(func() { kitH2ProbeIgnoreScope = prevIgnore })
	kitH2ProbeTarget, kitH2ProbeIgnoreScope = "https://127.0.0.1:1/", true
	kitH2ProbeCleartext, kitH2ProbeTimeout = false, time.Second

	refused := func(t *testing.T, wants ...string) {
		t.Helper()
		err := runKitH2Probe(kitH2ProbeCmd, nil)
		if err == nil {
			t.Fatal("expected a refusal, got nil")
		}
		if got := classifyExitCode(err); got != ExitUsageError {
			t.Errorf("exit code = %d, want %d (%v)", got, ExitUsageError, err)
		}
		for _, w := range wants {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("error %q does not contain %q", err, w)
			}
		}
		if strings.Contains(err.Error(), "not-a-real-password") {
			t.Errorf("error leaks the proxy password: %q", err)
		}
	}

	t.Run("--proxy", func(t *testing.T) {
		globalProxy = "http://user:not-a-real-password@127.0.0.1:9"
		refused(t, "--direct", "127.0.0.1:9")
	})
	t.Run("HTTPS_PROXY", func(t *testing.T) {
		globalProxy = ""
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
		refused(t, "--direct", "HTTPS_PROXY")
	})
	t.Run("NO_PROXY exempts the target", func(t *testing.T) {
		globalProxy = ""
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
		t.Setenv("NO_PROXY", "127.0.0.1")
		err := runKitH2Probe(kitH2ProbeCmd, nil)
		if err == nil {
			t.Fatal("expected a connection failure to 127.0.0.1:1, got nil")
		}
		if got := classifyExitCode(err); got == ExitUsageError {
			t.Errorf("NO_PROXY target refused as a usage error: %v", err)
		}
	})
}

// --direct sends anyway and records the proxy it bypassed, password masked.
func TestKitH2Probe_DirectRecordsTheBypass(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		_, _ = io.WriteString(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	h2ProbeFlagsReset(t)
	prevIgnore := kitH2ProbeIgnoreScope
	t.Cleanup(func() { kitH2ProbeIgnoreScope = prevIgnore })
	kitH2ProbeTarget, kitH2ProbeMethod, kitH2ProbeData = srv.URL+"/submit", "POST", "abc"
	kitH2ProbeHeaders, kitH2ProbeContentLength, kitH2ProbeOpenStream = nil, 3, false
	kitH2ProbeVerifyTLS, kitH2ProbeCleartext, kitH2ProbeChunkSize = false, false, 0
	kitH2ProbeTimeout, globalJSON = 5*time.Second, true
	kitH2ProbeIgnoreScope = true
	globalProxy = "http://user:not-a-real-password@127.0.0.1:9"
	kitH2ProbeDirect = true

	var runErr error
	out := captureStdout(t, func() { runErr = runKitH2Probe(kitH2ProbeCmd, nil) })
	if runErr != nil {
		t.Fatalf("runKitH2Probe: %v", runErr)
	}
	var doc struct {
		Items []kitH2ProbeItem `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Items) != 1 {
		t.Fatalf("output: %v\n%s", err, out)
	}
	item := doc.Items[0]
	if item.Route != "direct" || !item.Answered {
		t.Errorf("item = %+v; want route direct and answered", item)
	}
	if !strings.Contains(item.ProxyBypassed, "127.0.0.1:9") || strings.Contains(item.ProxyBypassed, "not-a-real-password") {
		t.Errorf("proxy_bypassed = %q; want the proxy with its password masked", item.ProxyBypassed)
	}
}

// A declared content-length the body falls short of: with the stream ended
// the server answers at once; with it left open the probe reports timed_out.
func TestKitH2Probe_TimingOracle(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	run := func(open bool) kitH2ProbeItem {
		h2ProbeFlagsReset(t)
		kitH2ProbeTarget, kitH2ProbeMethod, kitH2ProbeData = srv.URL+"/submit", "POST", "abc"
		kitH2ProbeHeaders, kitH2ProbeContentLength, kitH2ProbeOpenStream = nil, 30, open
		kitH2ProbeVerifyTLS, kitH2ProbeCleartext, kitH2ProbeChunkSize = false, false, 0
		kitH2ProbeTimeout, globalJSON = 1200*time.Millisecond, true
		kitH2ProbeIgnoreScope = true
		var runErr error
		out := captureStdout(t, func() { runErr = runKitH2Probe(kitH2ProbeCmd, nil) })
		if runErr != nil {
			t.Fatalf("runKitH2Probe: %v", runErr)
		}
		var doc struct {
			Items []kitH2ProbeItem `json:"items"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Items) != 1 {
			t.Fatalf("output: %v\n%s", err, out)
		}
		return doc.Items[0]
	}

	ended := run(false)
	if !ended.Answered || ended.TimedOut || ended.ALPN != "h2" || ended.BodyBytes != 3 || ended.DeclaredContentLength == nil || *ended.DeclaredContentLength != 30 {
		t.Fatalf("ended stream = %+v", ended)
	}
	if ended.Route != "direct" || ended.ProxyBypassed != "" {
		t.Fatalf("ended stream route = %q, proxy_bypassed = %q; want direct and none", ended.Route, ended.ProxyBypassed)
	}
	open := run(true)
	if open.Answered || !open.TimedOut || !open.OpenStream || open.ElapsedMS < 1200 {
		t.Fatalf("open stream = %+v; want timed_out after the 1.2s wait", open)
	}
}

func TestKitH2Probe_UsageErrors(t *testing.T) {
	h2ProbeFlagsReset(t)
	kitH2ProbeCleartext = false
	for _, target := range []string{"", "ftp://x/", "http://plain.test/"} {
		kitH2ProbeTarget = target
		if err := runKitH2Probe(kitH2ProbeCmd, nil); err == nil {
			t.Errorf("target %q accepted", target)
		}
	}
}
