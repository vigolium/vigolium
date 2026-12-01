package modkit_test

import (
	"context"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/modules/modkit"
)

// TestBrowserBudgetTotalIsMonotonic is the regression test for the per-scan cap:
// a finished probe frees its per-host slot but never gives its share of the
// total back, so probes that run one after another are capped too.
func TestBrowserBudgetTotalIsMonotonic(t *testing.T) {
	b := modkit.NewBrowserBudget(2, 3)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	releases := make([]func(), 0, 3)
	for i := 0; i < 3; i++ {
		// host-A and host-B mixed so per-host doesn't kick in
		host := "a"
		if i%2 == 0 {
			host = "b"
		}
		release, ok := b.Reserve(ctx, host)
		if !ok {
			t.Fatalf("reserve %d: unexpected !ok", i)
		}
		releases = append(releases, release)
	}

	// Fourth call must fail — total cap exhausted.
	if _, ok := b.Reserve(ctx, "c"); ok {
		t.Fatalf("expected fourth reserve to fail (total cap)")
	}

	// Releasing every probe must not hand any of the total back.
	for _, r := range releases {
		r()
	}
	if _, ok := b.Reserve(ctx, "c"); ok {
		t.Fatalf("expected reserve after release to still fail: the per-scan total is monotonic")
	}
}

// TestBrowserBudgetCancelledReserveReturnsToken: a reserve that gives up waiting
// on the per-host slot never launched a probe, so it does not count against the
// total.
func TestBrowserBudgetCancelledReserveReturnsToken(t *testing.T) {
	b := modkit.NewBrowserBudget(1, 2)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	rel1, ok := b.Reserve(ctx, "x")
	if !ok {
		t.Fatalf("first reserve failed")
	}

	// Same host, perHost=1: blocks until the tight ctx times out.
	tightCtx, tightCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer tightCancel()
	if _, ok := b.Reserve(tightCtx, "x"); ok {
		t.Fatalf("expected second per-host reserve to time out")
	}

	// The cancelled attempt gave its token back, so the second of two is still free.
	rel2, ok := b.Reserve(ctx, "y")
	if !ok {
		t.Fatalf("reserve after a cancelled attempt failed: the cancelled attempt kept its token")
	}

	// Total of 2 spent.
	if _, ok := b.Reserve(ctx, "z"); ok {
		t.Fatalf("expected third reserve to fail (total cap)")
	}

	rel1()
	rel2()
}

func TestBrowserBudgetPerHostBlocks(t *testing.T) {
	b := modkit.NewBrowserBudget(1, 10) // perHost=1
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	rel1, ok := b.Reserve(ctx, "host-x")
	if !ok {
		t.Fatalf("first reserve failed")
	}

	// Second call to same host should block until ctx times out.
	tightCtx, tightCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer tightCancel()
	if _, ok := b.Reserve(tightCtx, "host-x"); ok {
		t.Fatalf("expected second per-host reserve to time out")
	}

	// Different host still works concurrently.
	rel2, ok := b.Reserve(ctx, "host-y")
	if !ok {
		t.Fatalf("reserve on different host failed")
	}

	rel1()
	rel2()
}

func TestBrowserBudgetNilSafe(t *testing.T) {
	var b *modkit.BrowserBudget
	release, ok := b.Reserve(context.Background(), "h")
	if !ok {
		t.Fatalf("nil budget should be permissive")
	}
	release()
}
