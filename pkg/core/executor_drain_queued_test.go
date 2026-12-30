package core

import (
	"context"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/modules"
)

// TestDrainWaitsForQueuedItems: items already sent to the worker queue but not
// yet dequeued must keep the post-EOF drain open. Every outstanding-item slot is
// held until well past the first drain polls, so the worker cannot dequeue while
// nothing is in flight.
func TestDrainWaitsForQueuedItems(t *testing.T) {
	mod := newHookedModule(func(context.Context, *httpmsg.HttpRequestResponse, *modules.ScanContext) {})
	e := NewExecutor(ExecutorConfig{Workers: 1, SkipBaseline: true},
		&sliceSource{items: plainItems("/a", "/b")}, []modules.ActiveModule{mod}, nil)
	for range cap(e.pool.itemSlots) {
		e.pool.itemSlots <- struct{}{}
	}

	done := runExecute(t, e, context.Background())
	select {
	case <-done:
		t.Fatalf("Execute returned with items still queued: Processed() = %d, want 2", e.Processed())
	case <-time.After(100 * time.Millisecond):
	}
	for range cap(e.pool.itemSlots) {
		<-e.pool.itemSlots
	}
	waitClosed(t, done, "Execute to return")
	if got := e.Processed(); got != 2 {
		t.Fatalf("Processed() = %d, want 2", got)
	}
}
