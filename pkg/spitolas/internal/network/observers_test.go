package network

import (
	"sync"
	"testing"

	"github.com/vigolium/vigolium/pkg/deparos/waf"
)

func observedEntry(rawURL, resourceType string, status int, body string) *TrafficEntry {
	return &TrafficEntry{Request: RequestData{URL: rawURL}, ResourceType: resourceType,
		Response: &ResponseData{Status: status, Body: []byte(body)}}
}

// A session's capture outlives each seed's crawl, so the response hooks are
// swapped per crawl: each crawl sees only the responses captured while its
// hooks were installed, and a late release cannot clear a later crawl's hooks.
func TestSetObserversSwapsHooksPerCrawl(t *testing.T) {
	c := &Capture{}
	var first, second []string
	releaseFirst := c.SetObservers(func(e *TrafficEntry) { first = append(first, e.Request.URL) }, nil)
	c.observeResponse(observedEntry("https://app.test/1", "Document", 200, ""))

	releaseSecond := c.SetObservers(func(e *TrafficEntry) { second = append(second, e.Request.URL) }, nil)
	c.observeResponse(observedEntry("https://app.test/2", "XHR", 200, ""))
	releaseFirst() // the earlier crawl's release arrives late
	c.observeResponse(observedEntry("https://app.test/3", "Fetch", 200, ""))
	releaseSecond()
	c.observeResponse(observedEntry("https://app.test/4", "Document", 200, ""))

	if len(first) != 1 || first[0] != "https://app.test/1" {
		t.Errorf("first crawl observed %v, want only /1", first)
	}
	if len(second) != 2 || second[0] != "https://app.test/2" || second[1] != "https://app.test/3" {
		t.Errorf("second crawl observed %v, want /2 and /3", second)
	}
}

// Installed hooks take precedence over the OnResponse / OnBlock fields, the
// fields apply again once the hooks are released, and blocks reach the
// installed OnBlock.
func TestSetObserversOverridesTheFields(t *testing.T) {
	var viaField, viaHook, blocked []string
	c := &Capture{OnResponse: func(e *TrafficEntry) { viaField = append(viaField, e.Request.URL) }}
	release := c.SetObservers(
		func(e *TrafficEntry) { viaHook = append(viaHook, e.Request.URL) },
		func(host string, _ int, _ *waf.BlockResult) { blocked = append(blocked, host) },
	)
	c.observeResponse(observedEntry("https://app.test/api", "XHR", 403, "<h1>Forbidden</h1>"))
	release()
	c.observeResponse(observedEntry("https://app.test/after", "Document", 200, ""))

	if len(viaHook) != 1 || viaHook[0] != "https://app.test/api" {
		t.Errorf("installed hook observed %v, want only /api", viaHook)
	}
	if len(viaField) != 1 || viaField[0] != "https://app.test/after" {
		t.Errorf("field hook observed %v, want only /after", viaField)
	}
	if len(blocked) != 1 || blocked[0] != "app.test" {
		t.Errorf("blocks reported for %v, want [app.test]", blocked)
	}
}

// Hooks are swapped while the capture goroutine is observing responses (run
// under -race).
func TestSetObserversWhileObserving(t *testing.T) {
	c := &Capture{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			c.observeResponse(observedEntry("https://app.test/x", "XHR", 200, ""))
		}
	}()
	for i := 0; i < 200; i++ {
		release := c.SetObservers(func(*TrafficEntry) {}, nil)
		release()
	}
	wg.Wait()
}
