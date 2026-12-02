package agent

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A swarm stops between phases when its caller cancels it (Ctrl-C, agent
// cancel), but not for a run budget, which ends through its phases, nor for a
// --max-duration deadline.
func TestStoppedFromOutside(t *testing.T) {
	if stoppedFromOutside(context.Background()) {
		t.Fatal("a live context is not stopped")
	}

	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("interrupted by signal"))
	if !stoppedFromOutside(ctx) {
		t.Fatal("a caller's cancellation stops the swarm")
	}

	budget, cancelBudget := context.WithCancelCause(context.Background())
	cancelBudget(&BudgetExhaustedError{Reason: "token budget"})
	if stoppedFromOutside(budget) {
		t.Fatal("a budget stop is not a stop from outside")
	}

	deadline, cancelDeadline := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancelDeadline()
	<-deadline.Done()
	if stoppedFromOutside(deadline) {
		t.Fatal("a deadline is not a stop from outside")
	}
}
