package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/apicontract"
	"github.com/vigolium/vigolium/pkg/output"
	"github.com/vigolium/vigolium/pkg/types/severity"
)

func event(sev severity.Severity) *output.ResultEvent {
	return &output.ResultEvent{Info: output.Info{Severity: sev}}
}

func TestResetFailOnGateValidation(t *testing.T) {
	t.Cleanup(func() { scanFailOn = ""; failOnGateTriggered = false })

	scanFailOn = "HIGH " // mixed case + space, should normalize
	if err := resetFailOnGate(); err != nil {
		t.Fatalf("valid threshold rejected: %v", err)
	}
	if scanFailOn != "high" {
		t.Fatalf("threshold not normalized: %q", scanFailOn)
	}
	if failOnGateTriggered {
		t.Fatalf("reset should clear the triggered flag")
	}

	scanFailOn = "bogus"
	if err := resetFailOnGate(); err == nil {
		t.Fatalf("invalid threshold accepted")
	}

	scanFailOn = ""
	if err := resetFailOnGate(); err != nil {
		t.Fatalf("empty threshold should be a no-op: %v", err)
	}
}

func TestFailOnGateFromEvents(t *testing.T) {
	t.Cleanup(func() { scanFailOn = ""; failOnGateTriggered = false })

	events := []*output.ResultEvent{event(severity.Low), event(severity.High), event(severity.Info)}

	// Threshold high → trips (one High present).
	scanFailOn, failOnGateTriggered = "high", false
	failOnGateFromEvents(events, true)
	if !failOnGateTriggered {
		t.Fatalf("expected gate to trip on High at threshold high")
	}
	if err := failOnGateError(); err == nil {
		t.Fatalf("expected gate error when triggered")
	}

	// Threshold critical → does not trip (no Critical present).
	scanFailOn, failOnGateTriggered = "critical", false
	failOnGateFromEvents(events, true)
	if failOnGateTriggered {
		t.Fatalf("gate should not trip below threshold")
	}
	if err := failOnGateError(); err != nil {
		t.Fatalf("no gate error expected when not triggered: %v", err)
	}

	// Empty threshold → never trips.
	scanFailOn, failOnGateTriggered = "", false
	failOnGateFromEvents(events, true)
	if failOnGateTriggered {
		t.Fatalf("empty threshold must not trip the gate")
	}
}

func TestWithFailOnGate(t *testing.T) {
	resetGateEvalState(t)

	// A prior error always wins (scan failure outranks the gate).
	failOnGateTriggered = true
	scanFailOn = "high"
	prior := errExample
	if got := withFailOnGate(prior); !errors.Is(got, prior) {
		t.Fatalf("prior error should pass through unchanged")
	}

	// No prior error but gate tripped → gate error surfaces.
	if got := withFailOnGate(nil); got == nil {
		t.Fatalf("expected gate error to surface when no prior error")
	}

	// Gate not tripped → nil.
	failOnGateTriggered = false
	if got := withFailOnGate(nil); got != nil {
		t.Fatalf("expected nil when gate not tripped: %v", got)
	}
}

var errExample = &simpleErr{"boom"}

type simpleErr struct{ s string }

func (e *simpleErr) Error() string { return e.s }

// A gracefully interrupted scan is exit 5 with code interrupted; an earlier
// error (1) and the gate (4) still take precedence.
func TestWithFailOnGateInterrupted(t *testing.T) {
	resetGateEvalState(t)
	activeScanSignals = &scanSignalCoordinator{}
	activeScanSignals.interrupted.Store(true)

	err := withFailOnGate(nil)
	if classifyExitCode(err) != ExitIncomplete || classifyErrorCode(err, ExitIncomplete) != apicontract.CodeInterrupted {
		t.Fatalf("interrupted scan: %v (exit %d)", err, classifyExitCode(err))
	}
	if got := withFailOnGate(errors.New("boom")); classifyExitCode(got) != ExitError {
		t.Errorf("an earlier error must win: %v", got)
	}

	activeScanSignals = nil
	directScanInterrupted.Store(true)
	if err := withFailOnGate(nil); classifyErrorCode(err, classifyExitCode(err)) != apicontract.CodeInterrupted {
		t.Errorf("direct path interrupt: %v", err)
	}
}

// resetGateEvalState starts the test from clean exit-gate state (gates, partial
// coverage, interrupts and stop requests all feed withFailOnGate) and restores
// what it found.
func resetGateEvalState(t *testing.T) {
	t.Helper()
	prevFailOn, prevFailOnPartial := scanFailOn, scanFailOnPartial
	prevTriggered, prevEvalErr := failOnGateTriggered, gateEvalErr
	prevReason, prevSignals := partialGateReason, activeScanSignals
	clearInterrupts := func() {
		directScanInterrupted.Store(false)
		noteScanStopRequest("")
	}
	t.Cleanup(func() {
		scanFailOn, scanFailOnPartial = prevFailOn, prevFailOnPartial
		failOnGateTriggered, gateEvalErr = prevTriggered, prevEvalErr
		partialGateReason, activeScanSignals = prevReason, prevSignals
		clearInterrupts()
	})
	scanFailOn, scanFailOnPartial = "", false
	failOnGateTriggered, gateEvalErr = false, nil
	partialGateReason, activeScanSignals = "", nil
	clearInterrupts()
}

// A gate whose query failed (a locked store, say) must fail the run with exit
// 1; it used to return silently, so the scan exited 0 with the gate unchecked.
func TestFailOnGateEvaluationErrorFailsTheRun(t *testing.T) {
	resetGateEvalState(t)

	scanFailOn = "high"
	noteGateEvalError("the --fail-on gate", errors.New("database is locked"))

	err := withFailOnGate(nil)
	if err == nil {
		t.Fatalf("a gate that could not be evaluated must not read as a pass")
	}
	for _, want := range []string{"could not be evaluated", "database is locked"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if got := classifyExitCode(err); got != ExitError {
		t.Errorf("an evaluation failure is exit %d, got %d", ExitError, got)
	}

	// The first failure is the one reported.
	noteGateEvalError("the partial-coverage gate", errors.New("later failure"))
	if got := withFailOnGate(nil); got == nil || strings.Contains(got.Error(), "later failure") {
		t.Errorf("the first evaluation error must be kept: %v", got)
	}
}

// A gate that tripped is a definite answer (exit 4) and outranks an evaluation
// failure met alongside it.
func TestTrippedGateOutranksEvaluationError(t *testing.T) {
	resetGateEvalState(t)

	scanFailOn = "high"
	failOnGateTriggered = true
	noteGateEvalError("the partial-coverage gate", errors.New("database is locked"))

	if got := classifyExitCode(withFailOnGate(nil)); got != ExitFailOnGate {
		t.Fatalf("a tripped gate must win over an evaluation error: exit %d", got)
	}
}

func TestResetFailOnGateClearsEvaluationError(t *testing.T) {
	resetGateEvalState(t)

	noteGateEvalError("the --fail-on gate", errors.New("database is locked"))
	if gateEvalErr == nil {
		t.Fatalf("the evaluation error was not recorded")
	}
	scanFailOn = ""
	if err := resetFailOnGate(); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if gateEvalErr != nil {
		t.Fatalf("reset must clear the evaluation error, got %v", gateEvalErr)
	}
}

// The DB-path gate records a failed count query instead of swallowing it.
func TestEvaluateFailOnGateRecordsQueryError(t *testing.T) {
	resetGateEvalState(t)

	_, repo := writeBaselineStore(t, "scan-x")
	if err := repo.DB().Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	scanFailOn = "high"
	evaluateFailOnGate(repo, "", "scan-x", true)
	if gateEvalErr == nil {
		t.Fatalf("a failed findings count must be recorded as a gate evaluation error")
	}
	if failOnGateTriggered {
		t.Errorf("a failed count is not a tripped gate")
	}
	if got := classifyExitCode(withFailOnGate(nil)); got != ExitError {
		t.Errorf("the run must fail with exit %d, got %d", ExitError, got)
	}
}

// A run with no scan row (a signal during setup: the runner is discarded before
// it creates one) leaves the partial-coverage gate unevaluated, not failed, so
// the interrupt keeps its own exit code.
func TestPartialGateMissingScanRowIsUnknown(t *testing.T) {
	resetGateEvalState(t)
	activeScanSignals = &scanSignalCoordinator{}

	// A store with the schema but no row for this scan.
	_, repo := writeBaselineStore(t, "another-scan")

	scanFailOn = "high" // arms the partial gate
	evaluatePartialGate(repo, "never-created")
	if err := failOnGateError(); err != nil {
		t.Fatalf("a missing scan row must not be a gate evaluation error: %v", err)
	}
	if partialGateReason != "" {
		t.Errorf("a missing scan row is not partial coverage: %q", partialGateReason)
	}
	if err := withFailOnGate(nil); err != nil {
		t.Errorf("nothing tripped and nothing failed: %v", err)
	}

	activeScanSignals.interrupted.Store(true)
	err := withFailOnGate(nil)
	if classifyExitCode(err) != ExitIncomplete || classifyErrorCode(err, ExitIncomplete) != apicontract.CodeInterrupted {
		t.Errorf("the interrupt must win: %v (exit %d)", err, classifyExitCode(err))
	}
}

// A read of the scan row that fails for any other reason is still recorded.
func TestPartialGateRecordsReadError(t *testing.T) {
	resetGateEvalState(t)

	_, repo := writeBaselineStore(t, "scan-x")
	if err := repo.DB().Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	scanFailOn = "high"
	evaluatePartialGate(repo, "scan-x")
	if gateEvalErr == nil {
		t.Fatalf("a failed scan-row read must be recorded as a gate evaluation error")
	}
	if got := classifyExitCode(withFailOnGate(nil)); got != ExitError {
		t.Errorf("the run must fail with exit %d, got %d", ExitError, got)
	}
}
