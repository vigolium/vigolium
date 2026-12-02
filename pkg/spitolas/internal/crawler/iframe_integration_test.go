//go:build integration

package crawler

import (
	"context"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/action"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/config"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/testutil"
)

// =============================================================================
// Integration tests for iframe crawling with exact state/edge count assertions.
//
// The fixtures are Crawljax's iframe test site, but the counts are this
// crawler's, not Crawljax's. Two behaviours add edges Crawljax does not have:
//   - click-once is scoped per state (see CandidateElementExtractor.markChecked),
//     so a link still present in a state reached by another link is clicked
//     again from that state;
//   - backtracking records a "reload" edge from the state it leaves to the index
//     (the state the crawl ends in has none).
//
// One behaviour removes states Crawljax has: structural near-duplicate
// detection (state.StructSimHash, docs/native-scan/phases/spidering.md). Every
// element on this site only rewrites the text of a #content div or a button's
// value, so every page a click reaches has the index's tag structure. While the
// captured DOM stays under minStructElements (the frames not crawled) each
// reached page is still its own state; once the four frame documents are
// flattened into it (CrawlFrames) it has enough elements to get a StructID,
// and every page after the first is a structural clone of the first.
// =============================================================================

// iframeSiteClicks is the number of click edges per frame context a depth-one
// crawl of the whole iframe site records: one per clickable element. A click
// edge is recorded only when the click changed the captured DOM, so a frame's
// count also shows that a change inside that frame was seen.
var iframeSiteClicks = map[string]int{
	"":               3, // index.html: #top-click-1..3
	"frame0":         2, // iframe.html: 2 anchors
	"frame0.nested":  3, // page0-0-0.html: 1 anchor + button001, button002
	"frame1":         2, // iframe2.html: 2 anchors
	"frame1.frame10": 1, // subiframe.html: 1 anchor
}

// TestIFrameCrawlable tests crawling into iframes, including nested ones.
// Expected: 2 states, 12 edges
//
// The site has 11 clickable elements across five frame contexts (see
// iframeSiteClicks).
//
// MaxDepth is 1: with per-state click-once every state reached re-offers all
// eleven elements, so a deeper crawl of this site does not converge within any
// reasonable budget and its counts would only measure how far it got. At depth
// one each element is clicked once from the index (11 click edges). The first
// click's page is a new state; the other ten are its structural clones (see
// above), so the crawl has 2 states, and its backtracks are one reload edge
// from that state to the index.
func TestIFrameCrawlable(t *testing.T) {
	const (
		NUMBER_OF_STATES = 2
		NUMBER_OF_EDGES  = 12
	)

	server := testutil.IFrameSiteServer()
	defer server.Close()

	cfg, err := config.New(server.URL())
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}
	cfg.Headless = true
	cfg.MaxDepth = 1
	cfg.CrawlFrames = true
	cfg.MaxDuration = 120 * time.Second
	cfg.WaitAfterEvent = 100 * time.Millisecond
	cfg.WaitAfterReload = 100 * time.Millisecond
	cfg.ClickSelectors = []string{"a", "input"}
	crawler, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create crawler: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	result, err := crawler.Run(ctx)
	if err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}

	assertFrameClicks(t, result, iframeSiteClicks)

	if result.StateCount() != NUMBER_OF_STATES {
		t.Errorf("StateCount() = %d, want %d",
			result.StateCount(), NUMBER_OF_STATES)
	}

	if result.EdgeCount() != NUMBER_OF_EDGES {
		t.Errorf("EdgeCount() = %d, want %d",
			result.EdgeCount(), NUMBER_OF_EDGES)
	}
}

// assertFrameClicks checks the click edges per frame context of a depth-one
// crawl: each frame must have exactly want[frame] of them (a frame not in want,
// none), and every one must leave the index state. The top-level document is "".
func assertFrameClicks(t *testing.T, result *Result, want map[string]int) {
	t.Helper()
	index := result.GetIndexState()
	if index == nil {
		t.Fatal("crawl has no index state")
	}
	clicked := make(map[string]int)
	for _, e := range result.Graph.AllEdges() {
		if e.EventType != action.EventTypeClick {
			continue
		}
		clicked[e.RelatedFrame]++
		if e.SourceStateID != index.ID {
			t.Errorf("click edge in frame %q leaves state %s, not the index", e.RelatedFrame, e.SourceStateID)
		}
	}
	for f, n := range want {
		if clicked[f] != n {
			t.Errorf("frame %q has %d click edge(s), want %d; clicks per frame: %v", f, clicked[f], n, clicked)
		}
	}
	for f, n := range clicked {
		if _, ok := want[f]; !ok {
			t.Errorf("frame %q was clicked %d time(s), want none", f, n)
		}
	}
}

// TestIFrameExclusions tests excluding specific iframes from crawling.
// Expected: NUMBER_OF_STATES = 4, NUMBER_OF_EDGES = 11 — no frame is crawled, so the
// three top links give 3 edges from the index, 6 re-clicks between the three
// content states, and 2 reload edges.
func TestIFrameExclusions(t *testing.T) {
	const (
		NUMBER_OF_STATES = 4
		NUMBER_OF_EDGES  = 11
	)

	server := testutil.IFrameSiteServer()
	defer server.Close()

	cfg, err := config.New(server.URL())
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}
	cfg.Headless = true
	cfg.MaxDepth = 3
	cfg.CrawlFrames = true
	cfg.MaxDuration = 120 * time.Second
	cfg.WaitAfterEvent = 100 * time.Millisecond
	cfg.WaitAfterReload = 100 * time.Millisecond

	cfg.ExcludeFrames = []string{"frame1", "sub", "frame0"}

	crawler, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create crawler: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	result, err := crawler.Run(ctx)
	if err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}

	if result.StateCount() != NUMBER_OF_STATES {
		t.Errorf("StateCount() = %d, want %d",
			result.StateCount(), NUMBER_OF_STATES)
	}

	if result.EdgeCount() != NUMBER_OF_EDGES {
		t.Errorf("EdgeCount() = %d, want %d",
			result.EdgeCount(), NUMBER_OF_EDGES)
	}
}

// TestIFramesNotCrawled tests disabling iframe crawling entirely.
// Expected: NUMBER_OF_STATES = 4, NUMBER_OF_EDGES = 11 — no frame is crawled, so the
// three top links give 3 edges from the index, 6 re-clicks between the three
// content states, and 2 reload edges.
func TestIFramesNotCrawled(t *testing.T) {
	const (
		NUMBER_OF_STATES = 4
		NUMBER_OF_EDGES  = 11
	)

	server := testutil.IFrameSiteServer()
	defer server.Close()

	cfg, err := config.New(server.URL())
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}
	cfg.Headless = true
	cfg.MaxDepth = 3
	cfg.CrawlFrames = false
	cfg.MaxDuration = 120 * time.Second
	cfg.WaitAfterEvent = 100 * time.Millisecond
	cfg.WaitAfterReload = 100 * time.Millisecond

	crawler, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create crawler: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	result, err := crawler.Run(ctx)
	if err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}

	if result.StateCount() != NUMBER_OF_STATES {
		t.Errorf("StateCount() = %d, want %d",
			result.StateCount(), NUMBER_OF_STATES)
	}

	if result.EdgeCount() != NUMBER_OF_EDGES {
		t.Errorf("EdgeCount() = %d, want %d",
			result.EdgeCount(), NUMBER_OF_EDGES)
	}
}

// TestIFramesWildcardsNotCrawled tests wildcard exclusion of iframes.
// Expected: NUMBER_OF_STATES = 4, NUMBER_OF_EDGES = 11 — no frame is crawled, so the
// three top links give 3 edges from the index, 6 re-clicks between the three
// content states, and 2 reload edges.
func TestIFramesWildcardsNotCrawled(t *testing.T) {
	const (
		NUMBER_OF_STATES = 4
		NUMBER_OF_EDGES  = 11
	)

	server := testutil.IFrameSiteServer()
	defer server.Close()

	cfg, err := config.New(server.URL())
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}
	cfg.Headless = true
	cfg.MaxDepth = 3
	cfg.CrawlFrames = true
	cfg.MaxDuration = 120 * time.Second
	cfg.WaitAfterEvent = 100 * time.Millisecond
	cfg.WaitAfterReload = 100 * time.Millisecond

	// Using glob pattern - frame% matches frame0, frame1, etc.
	cfg.ExcludeFrames = []string{"frame*", "sub"}

	crawler, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create crawler: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	result, err := crawler.Run(ctx)
	if err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}

	if result.StateCount() != NUMBER_OF_STATES {
		t.Errorf("StateCount() = %d, want %d",
			result.StateCount(), NUMBER_OF_STATES)
	}

	if result.EdgeCount() != NUMBER_OF_EDGES {
		t.Errorf("EdgeCount() = %d, want %d",
			result.EdgeCount(), NUMBER_OF_EDGES)
	}
}

// TestCrawlingOnlySubFrames tests excluding a nested frame path while its
// parent frame is still crawled.
// Expected: NUMBER_OF_STATES = 2, NUMBER_OF_EDGES = 11 — TestIFrameCrawlable's
// depth-one crawl minus the click edge of the one element inside
// frame1.frame10. The excluded frame's document is still captured, so the
// remaining ten clicks fold into one state exactly as there. See
// TestIFrameCrawlable for why MaxDepth is 1.
func TestCrawlingOnlySubFrames(t *testing.T) {
	const (
		NUMBER_OF_STATES = 2
		NUMBER_OF_EDGES  = 11
	)

	server := testutil.IFrameSiteServer()
	defer server.Close()

	cfg, err := config.New(server.URL())
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}
	cfg.Headless = true
	cfg.MaxDepth = 1
	cfg.CrawlFrames = true
	cfg.MaxDuration = 120 * time.Second
	cfg.WaitAfterEvent = 100 * time.Millisecond
	cfg.WaitAfterReload = 100 * time.Millisecond
	cfg.ClickSelectors = []string{"a", "input"}

	cfg.ExcludeFrames = []string{"frame1.frame10"}

	crawler, err := New(cfg)
	if err != nil {
		t.Fatalf("Failed to create crawler: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	result, err := crawler.Run(ctx)
	if err != nil {
		t.Fatalf("Crawl failed: %v", err)
	}

	want := make(map[string]int, len(iframeSiteClicks))
	for f, n := range iframeSiteClicks {
		if f != "frame1.frame10" {
			want[f] = n
		}
	}
	assertFrameClicks(t, result, want)

	if result.StateCount() != NUMBER_OF_STATES {
		t.Errorf("StateCount() = %d, want %d",
			result.StateCount(), NUMBER_OF_STATES)
	}

	if result.EdgeCount() != NUMBER_OF_EDGES {
		t.Errorf("EdgeCount() = %d, want %d",
			result.EdgeCount(), NUMBER_OF_EDGES)
	}
}
