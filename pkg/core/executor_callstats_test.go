package core

import (
	"context"
	"testing"
	"time"

	"github.com/vigolium/vigolium/pkg/core/stats"
	"github.com/vigolium/vigolium/pkg/http"
	"github.com/vigolium/vigolium/pkg/output"
)

// A module call that saw its host throttle it (CallStats.Throttled > 0) and
// found nothing is inconclusive, not clean: it is counted as an
// inconclusive_throttled skip and in the module metrics. A call that found
// something while throttled keeps its finding and is not counted. The coverage
// ledger follows the same split: the throttled clean call is not recorded as
// done (a resumed scan runs it again), the one with a finding is.
func TestRunActiveWithTimeout_ThrottledCallIsInconclusive(t *testing.T) {
	reqClient := newAbandonTestRequester(t)
	_, item := makeTestItem("example.com", "/", "ok")

	run := func(id string, events []*output.ResultEvent) (*Executor, callOutcome) {
		e := &Executor{
			cfg:           ExecutorConfig{ActiveModuleTimeout: 5 * time.Second},
			moduleMetrics: &stats.ModuleMetrics{},
		}
		res := e.runActiveWithTimeout(context.Background(),
			func(_ context.Context, client *http.Requester) ([]*output.ResultEvent, error) {
				cs := client.CallStats()
				if cs == nil {
					t.Fatal("per-call requester has no CallStats")
				}
				cs.Throttled.Add(2)
				return events, nil
			},
			&fakeActiveModule{id: id}, item, reqClient, func() {}, 0)
		completed := res.completed
		if !completed {
			t.Fatal("expected completed")
		}
		return e, res
	}

	e, res := run("throttled-clean", nil)
	if got := e.ModuleSkips()["throttled-clean"][SkipReasonInconclusiveThrottled]; got != 1 {
		t.Fatalf("inconclusive_throttled = %d, want 1", got)
	}
	if got := e.ModuleMetrics()["throttled-clean"].Inconclusive; got != 1 {
		t.Fatalf("metrics Inconclusive = %d, want 1", got)
	}
	if res.coverageDone() {
		t.Fatal("a throttled call with no finding counted as covered")
	}

	finding := &output.ResultEvent{RecordKind: output.RecordKindFinding}
	e, res = run("throttled-found", []*output.ResultEvent{finding})
	if got := e.ModuleSkips()["throttled-found"][SkipReasonInconclusiveThrottled]; got != 0 {
		t.Fatalf("a call with a finding counted inconclusive (%d)", got)
	}
	if !res.coverageDone() {
		t.Fatal("a throttled call that reported a finding did not count as covered")
	}
}

// A module call that had a request refused by the request budget
// (CallStats.BudgetRefused > 0) and found nothing is not recorded as covered:
// the refused requests never reached the target, so a resumed scan has to run
// the call again, and it is counted as an inconclusive_budget skip. A finding
// the same call reported stands, and a call the budget never touched is a
// clean pass.
func TestRunActiveWithTimeout_BudgetRefusedCallIsNotCovered(t *testing.T) {
	reqClient := newAbandonTestRequester(t)
	_, item := makeTestItem("example.com", "/", "ok")

	var e *Executor
	run := func(id string, refused bool, events []*output.ResultEvent) callOutcome {
		e = &Executor{
			cfg:           ExecutorConfig{ActiveModuleTimeout: 5 * time.Second},
			moduleMetrics: &stats.ModuleMetrics{},
		}
		res := e.runActiveWithTimeout(context.Background(),
			func(_ context.Context, client *http.Requester) ([]*output.ResultEvent, error) {
				if refused {
					cs := client.CallStats()
					if cs == nil {
						t.Error("per-call requester has no CallStats")
						return events, nil
					}
					cs.BudgetRefused.Add(1)
				}
				return events, nil
			},
			&fakeActiveModule{id: id}, item, reqClient, func() {}, 0)
		if !res.completed {
			t.Fatal("expected completed")
		}
		return res
	}

	if res := run("budget-clean", true, nil); res.coverageDone() {
		t.Fatal("a budget-refused call with no finding counted as covered")
	}
	// Counted on the skip ledger, which finding verify reads its verdict from.
	if got := e.ModuleSkips()["budget-clean"][SkipReasonInconclusiveBudget]; got != 1 {
		t.Fatalf("inconclusive_budget = %d, want 1", got)
	}
	if got := e.ModuleMetrics()["budget-clean"].Inconclusive; got != 1 {
		t.Fatalf("metrics Inconclusive = %d, want 1", got)
	}
	finding := &output.ResultEvent{RecordKind: output.RecordKindFinding}
	if res := run("budget-found", true, []*output.ResultEvent{finding}); !res.coverageDone() {
		t.Fatal("a budget-refused call that reported a finding did not count as covered")
	}
	if got := e.ModuleSkips()["budget-found"][SkipReasonInconclusiveBudget]; got != 0 {
		t.Fatalf("a budget-refused call with a finding counted inconclusive (%d)", got)
	}
	if res := run("untouched", false, nil); !res.coverageDone() {
		t.Fatal("a call the budget never refused did not count as covered")
	}
}

// The skip ledger counts per (module, reason), ignores unknown reasons and is
// safe on a nil receiver.
func TestModuleSkipLedgerSnapshot(t *testing.T) {
	var l moduleSkipLedger
	l.note("m", SkipReasonIPType)
	l.note("m", SkipReasonIPType)
	l.note("m", "not-a-reason")
	snap := l.snapshot()
	if snap["m"][SkipReasonIPType] != 2 || len(snap["m"]) != 1 {
		t.Fatalf("snapshot = %v", snap)
	}
	var nilLedger *moduleSkipLedger
	nilLedger.note("m", SkipReasonIPType) // must not panic
}
