package crawler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/state"
)

func TestResetFailureBackoff(t *testing.T) {
	tests := []struct {
		n    int
		want time.Duration
	}{
		{0, 250 * time.Millisecond},
		{1, 250 * time.Millisecond},
		{2, 500 * time.Millisecond},
		{3, time.Second},
		{4, 2 * time.Second},
		{5, 4 * time.Second},
		{6, 5 * time.Second},
		{500, 5 * time.Second},
	}
	for _, tt := range tests {
		if got := resetFailureBackoff(tt.n); got != tt.want {
			t.Errorf("resetFailureBackoff(%d) = %s, want %s", tt.n, got, tt.want)
		}
	}
}

// Failed resets extend the failure streak, so MaxConsecutiveFails ends a crawl
// whose target or browser is gone.
func TestResetFailuresCountTowardTheFailureStreak(t *testing.T) {
	c := newTestCrawler(t, 0)
	c.config.MaxConsecutiveFails = 3
	live := context.Background()
	if c.shouldTerminate(live) {
		t.Fatal("a fresh crawler must not terminate")
	}
	// A cancelled context skips the pause, so the test does not sleep.
	noWait, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 3; i++ {
		c.noteResetFailure(noWait, 0, errors.New("reset navigation failed: connection refused"))
	}
	st := c.GetStats()
	if st.ResetFailures != 3 || st.ConsecutiveFailures != 3 {
		t.Fatalf("ResetFailures=%d ConsecutiveFailures=%d, want 3 and 3", st.ResetFailures, st.ConsecutiveFailures)
	}
	if !c.shouldTerminate(live) {
		t.Fatal("three failed resets with MaxConsecutiveFails=3 must end the crawl")
	}
}

// execute on a crawler with no browser: reset fails at once. The failure must
// be counted and followed by a pause — before this, execute returned
// immediately and the caller re-queued the state in a tight loop.
func TestExecuteBacksOffWhenResetFails(t *testing.T) {
	c := newTestCrawler(t, 0)
	index := state.NewIndex("http://example.com", "", "<p>index</p>")
	c.graph.AddState(index)
	c.primary.stateMachine = state.NewStateMachineWithOnURLSet(c.graph, index, nil)
	task := state.New("http://example.com/a", "", "<p>a</p>", 1)

	start := time.Now()
	c.execute(context.Background(), c.primary, task)
	elapsed := time.Since(start)

	st := c.GetStats()
	if st.ResetFailures != 1 || st.ConsecutiveFailures != 1 {
		t.Fatalf("ResetFailures=%d ConsecutiveFailures=%d, want 1 and 1", st.ResetFailures, st.ConsecutiveFailures)
	}
	if elapsed < 200*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("execute returned after %s, want about the first backoff (250ms)", elapsed)
	}

	// A cancelled crawl is not a failing target.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	c.execute(cancelled, c.primary, task)
	if got := c.GetStats().ResetFailures; got != 1 {
		t.Fatalf("a cancelled crawl counted a reset failure: ResetFailures=%d, want 1", got)
	}
}

func TestReleaseRawHTML(t *testing.T) {
	const html = "<html><body>a</body></html>"
	c := newTestCrawler(t, 0)
	s := state.New("http://example.com/a", html, "<p>a</p>", 1)
	c.releaseRawHTML(s)
	if s.RawHTML != "" || s.RawSize() != len(html) {
		t.Fatalf("RawHTML=%q RawSize=%d, want the HTML dropped and its size kept", s.RawHTML, s.RawSize())
	}

	c.config.KeepRawHTML = true
	kept := state.New("http://example.com/b", html, "<p>b</p>", 1)
	c.releaseRawHTML(kept)
	if kept.RawHTML != html {
		t.Fatal("KeepRawHTML must keep the HTML")
	}
	c.releaseRawHTML(nil) // must not panic
}
