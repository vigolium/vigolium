package crawler

import (
	"context"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/deparos/waf"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/network"
)

// fakeObservers records what a crawl installs on its capture.
type fakeObservers struct {
	onResponse func(entry *network.TrafficEntry)
	onBlock    func(host string, status int, block *waf.BlockResult)
	installs   int
	releases   int
}

func (f *fakeObservers) SetObservers(onResponse func(entry *network.TrafficEntry), onBlock func(host string, status int, block *waf.BlockResult)) func() {
	f.installs++
	f.onResponse, f.onBlock = onResponse, onBlock
	return func() { f.releases++ }
}

// observeCapture is what crawlWithBrowser runs for every crawl, whether the
// capture is the crawl's own (Run) or a session's (RunOnBrowser): responses
// reach the live session's detector, its re-login signal is watched, and
// blocks reach OnBlock.
func TestObserveCaptureWiresSessionMonitorAndBlocks(t *testing.T) {
	c := newTestCrawler(t, 0)
	mon := &fakeMonitor{gen: 1, changed: make(chan struct{}, 1)}
	var blocked []string
	c.config.AuthMonitor = mon
	c.config.OnBlock = func(host string, _ int, _ *waf.BlockResult) { blocked = append(blocked, host) }

	sink := &fakeObservers{}
	stop := c.observeCapture(context.Background(), sink)
	if sink.installs != 1 || sink.onResponse == nil || sink.onBlock == nil {
		t.Fatalf("installs=%d onResponse set=%v onBlock set=%v, want 1, true, true",
			sink.installs, sink.onResponse != nil, sink.onBlock != nil)
	}

	sink.onResponse(&network.TrafficEntry{Response: &network.ResponseData{Status: 401}})
	if len(mon.observed) != 1 || mon.observed[0] != 401 {
		t.Errorf("session monitor observed %v, want [401]", mon.observed)
	}
	sink.onBlock("app.test", 403, nil)
	if len(blocked) != 1 || blocked[0] != "app.test" {
		t.Errorf("OnBlock received %v, want [app.test]", blocked)
	}

	mon.changed <- struct{}{}
	deadline := time.Now().Add(2 * time.Second)
	for !c.authDirty.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !c.authDirty.Load() {
		t.Error("a re-login signal did not mark the crawl auth-dirty: the watcher is not running")
	}

	stop()
	if sink.releases != 1 {
		t.Errorf("releases = %d, want 1", sink.releases)
	}
}

// Without a live session only OnBlock is installed.
func TestObserveCaptureWithoutSessionMonitor(t *testing.T) {
	c := newTestCrawler(t, 0)
	c.config.OnBlock = func(string, int, *waf.BlockResult) {}
	sink := &fakeObservers{}
	stop := c.observeCapture(context.Background(), sink)
	defer stop()
	if sink.onResponse != nil {
		t.Error("no session monitor: OnResponse must stay unset")
	}
	if sink.onBlock == nil {
		t.Error("OnBlock must be installed")
	}
}
