package ratelimit

import (
	"context"
	"testing"
	"time"
)

// A 429 pauses the host (acquires wait ≥ ~1s) and halves its limit,
// even in WAF-auto-arm mode before any WAF block.
func TestFeedback_ThrottlePausesAndHalves(t *testing.T) {
	h := NewHostRateLimiter(HostRateLimiterConfig{MaxPerHost: 8, WafAutoArm: true})
	defer func() { _ = h.Close() }()
	ctx := context.Background()
	const host = "a.test"
	if err := h.Acquire(ctx, host); err != nil {
		t.Fatal(err)
	}
	h.Release(host)
	before, _ := h.CurrentLimit(host)

	h.Feedback(host, FeedbackOutcome{Status: 429})
	if h.PausedUntil(host).IsZero() {
		t.Fatal("429 did not pause the host")
	}
	after, _ := h.CurrentLimit(host)
	if after >= before || after != max(before/2, 1) {
		t.Errorf("limit %d -> %d, want halved", before, after)
	}
	start := time.Now()
	if err := h.AcquireWithTimeoutContext(ctx, host); err != nil {
		t.Fatal(err)
	}
	h.Release(host)
	if waited := time.Since(start); waited < 900*time.Millisecond {
		t.Errorf("acquire waited %v, want >= ~1s", waited)
	}
}

// A 503 needs a Retry-After to count as a throttle; Retry-After sets the pause.
func TestFeedback_RetryAfterAndPlain503(t *testing.T) {
	h := NewHostRateLimiter(HostRateLimiterConfig{MaxPerHost: 4})
	defer func() { _ = h.Close() }()
	h.Feedback("b.test", FeedbackOutcome{Status: 503})
	if !h.PausedUntil("b.test").IsZero() {
		t.Error("a plain 503 must not pause")
	}
	h.Feedback("b.test", FeedbackOutcome{Status: 503, RetryAfter: 3 * time.Second})
	until := h.PausedUntil("b.test")
	if d := time.Until(until); d < 2500*time.Millisecond || d > 3500*time.Millisecond {
		t.Errorf("pause = %v, want ~3s", d)
	}
	// Clamped to 60s.
	h.Feedback("c.test", FeedbackOutcome{Status: 429, RetryAfter: time.Hour})
	if d := time.Until(h.PausedUntil("c.test")); d > 61*time.Second {
		t.Errorf("pause = %v, want clamped to 60s", d)
	}
	// Cancellation unblocks a paused acquire.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := h.Acquire(ctx, "c.test"); err == nil {
		t.Error("acquire on a paused host must honour ctx")
	}
}

// A host that throttles everything without Retry-After stops stalling the
// scan after maxPausedThrottles pauses.
func TestFeedback_PersistentThrottleStopsPausing(t *testing.T) {
	h := NewHostRateLimiter(HostRateLimiterConfig{MaxPerHost: 4})
	defer func() { _ = h.Close() }()
	const host = "d.test"
	for i := 0; i < maxPausedThrottles; i++ {
		h.Feedback(host, FeedbackOutcome{Status: 429})
	}
	until := h.PausedUntil(host)
	h.Feedback(host, FeedbackOutcome{Status: 429})
	if got := h.PausedUntil(host); got.After(until) {
		t.Errorf("pause extended past the streak bound: %v -> %v", until, got)
	}
	if h.ThrottleStreak(host) != maxPausedThrottles+1 {
		t.Errorf("streak = %d", h.ThrottleStreak(host))
	}
	h.Feedback(host, FeedbackOutcome{Status: 200})
	if h.ThrottleStreak(host) != 0 {
		t.Error("a healthy response resets the streak")
	}
}

// Idle eviction must not drop a host that is inside a throttle pause: the
// entry carries the pause, so evicting it lets the next request straight
// through. Once the pause is over the entry is evicted like any idle host.
func TestEviction_SparesPausedHost(t *testing.T) {
	h := NewHostRateLimiter(HostRateLimiterConfig{
		MaxPerHost: 4, EvictAfter: 20 * time.Millisecond, EvictInterval: 10 * time.Millisecond,
	})
	defer func() { _ = h.Close() }()
	const host = "paused.test"
	h.Feedback(host, FeedbackOutcome{Status: 429, RetryAfter: time.Second})
	time.Sleep(200 * time.Millisecond) // ten times EvictAfter, about twenty eviction passes
	if h.PausedUntil(host).IsZero() {
		t.Fatal("a paused host was evicted before its pause ended")
	}

	deadline := time.After(5 * time.Second)
	for {
		if tracked, _ := h.Stats(); tracked == 0 {
			return // evicted once the pause was over
		}
		select {
		case <-deadline:
			t.Fatal("the host was not evicted within 5s of its 1s pause ending")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
