package modules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/regexgate"
)

// The literal gate may only save time. This runs the whole passive module set
// over bodies dense with detector triggers, once gated and once on the plain
// regexps, and requires the same findings. The bodies are the passive modules'
// own test sources, which hold the positive cases for every pattern.
func TestPassiveFindingsUnaffectedByRegexGate(t *testing.T) {
	files, err := filepath.Glob("passive/*/*_test.go")
	if err != nil || len(files) < 50 {
		t.Fatalf("found %d corpus files (err %v)", len(files), err)
	}
	contentTypes := []string{"text/html; charset=utf-8", "application/javascript", "application/json", "text/plain"}
	statuses := []string{"200 OK", "500 Internal Server Error"}

	findings := func(m PassiveModule, raw string) []string {
		req := httpmsg.NewHttpRequestWithService(httpmsg.NewServiceSecure("h.example.com", 443, true),
			[]byte("GET /p?q=shoes&id=1 HTTP/1.1\r\nHost: h.example.com\r\n\r\n"))
		item := httpmsg.NewHttpRequestResponse(req, httpmsg.NewHttpResponse([]byte(raw)))
		if !m.CanProcess(item) {
			return nil
		}
		events, err := m.ScanPerRequest(item, &modkit.ScanContext{})
		if err != nil {
			t.Fatalf("%s: %v", m.ID(), err)
		}
		var out []string
		for _, ev := range events {
			// Some modules collect evidence from a map, so its order is not stable.
			slices.Sort(ev.ExtractedResults)
			b, err := json.Marshal(ev)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, string(b))
		}
		slices.Sort(out)
		return out
	}

	reported := map[string]bool{}
	for i, name := range files {
		if testing.Short() && i%4 != 0 {
			continue
		}
		body, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		// Each file goes through half of the type and status combinations.
		for j, ct := range contentTypes {
			raw := "HTTP/1.1 " + statuses[(i+j)%2] + "\r\nContent-Type: " + ct + "\r\n\r\n" + string(body)
			for _, m := range GetPassiveModules() {
				if m.ScanScopes()&ScanScopeRequest == 0 {
					continue
				}
				ungated := func() []string {
					defer regexgate.SetBypassForTest(true)()
					return findings(m, raw)
				}
				want, got := ungated(), findings(m, raw)
				// A module that picks a value from a map varies by itself. Accept the
				// gated output only if the plain regexps can produce exactly that too.
				for retry := 0; retry < 50 && !slices.Equal(got, want); retry++ {
					want = ungated()
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s on %s as %s:\ngated:   %s\nungated: %s", m.ID(), name, ct, strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
				if len(want) > 0 {
					reported[m.ID()] = true
				}
			}
		}
	}
	t.Logf("%d modules reported findings", len(reported))
	if len(reported) < 20 {
		t.Errorf("only %d modules reported anything; the corpus no longer exercises the detectors", len(reported))
	}
}
