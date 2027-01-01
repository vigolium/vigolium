//go:build live

package osint

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/vigolium/vigolium/pkg/harvester"
)

// These ask the real services, so they run only with the live build tag:
//
//	LIVE_TEXT=openai.com go test -tags live -run TestLive -v ./pkg/osint

func liveText() string {
	if t := os.Getenv("LIVE_TEXT"); t != "" {
		return t
	}
	return "openai.com"
}

func TestLiveCodeSources(t *testing.T) {
	text := liveText()
	for _, s := range openCodeSources {
		if only := os.Getenv("LIVE_SOURCES"); only != "" && !slices.Contains(strings.Split(only, ","), s.name) {
			continue
		}
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			var first time.Duration
			res, err := NewCodeClient(harvester.NewHTTPClient(30*time.Second, os.Getenv("LIVE_PROXY")), nil).
				CodeSearch(context.Background(), []string{text}, []string{s.name}, 1, func(CodeMatch) {
					if first == 0 {
						first = time.Since(start)
					}
				})
			if !assert.NoError(t, err) {
				return
			}
			t.Logf("%-14s %4d rows, first after %s, all after %s, errors %v", s.name, len(res.Items),
				first.Round(time.Millisecond), time.Since(start).Round(time.Millisecond), res.Errors)
			for _, m := range res.Items[:min(2, len(res.Items))] {
				t.Logf("    %s | %s | %s | %.120q", m.Repo, m.Path, m.URL, m.Snippet)
			}
			assert.Empty(t, res.Errors)
			assert.NotEmpty(t, res.Items)
		})
	}
}

// A refusal is a pass here only when it is reported as one: which engines answer
// depends on the network the test runs from.
func TestLiveWebEngines(t *testing.T) {
	pages := NewPageFetcher(20*time.Second, os.Getenv("LIVE_PROXY"), true, os.Getenv("LIVE_BROWSER"))
	defer pages.Close()
	start, arrived := time.Now(), map[string]bool{}
	res, err := WebSearch(context.Background(), pages, []string{`"` + liveText() + `"`}, nil, 1, func(h WebHit) {
		if !arrived[h.Source] {
			arrived[h.Source] = true
			t.Logf("%s answered after %s", h.Source, time.Since(start).Round(time.Millisecond))
		}
	})
	if !assert.NoError(t, err) {
		return
	}
	t.Logf("%d results after %s", len(res.Items), time.Since(start).Round(time.Millisecond))
	count := map[string]int{}
	for _, h := range res.Items {
		if count[h.Source]++; count[h.Source] <= 2 {
			t.Logf("    %s | %s | %s | %.100q", h.Source, h.URL, h.Title, h.Snippet)
		}
	}
	for _, e := range res.Errors {
		t.Logf("    refused: %s: %s", e.Source, e.Error)
	}
	for _, name := range WebEngines {
		failed := slices.ContainsFunc(res.Errors, func(e SourceError) bool { return e.Source == name })
		assert.True(t, count[name] > 0 || failed, "%s gave neither results nor an error", name)
	}
}
