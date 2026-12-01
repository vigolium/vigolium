package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	"github.com/vigolium/vigolium/pkg/apicontract"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/output"
	"github.com/vigolium/vigolium/pkg/terminal"
)

// scanFailOn is the --fail-on threshold. When non-empty, a scan exits non-zero
// if it produced a finding at or above this severity — for CI / coding-agent
// gating. The gate only affects the exit code; all reports and JSON are still
// written first.
var scanFailOn string

// failOnGateTriggered records whether the current scan tripped --fail-on. It is
// set while the findings are in hand (DB still open, or in-memory result) and is
// converted into a non-zero exit at the top-level RunE — after output is written
// — so a tripped gate never suppresses the very findings the agent asked for.
var failOnGateTriggered bool

// scanFailOnPartial is --fail-on-partial: exit 5 (incomplete) when the scan's
// coverage was partial. --fail-on implies it: a CI gate that goes green on a
// scan that never ran half its phases is not a gate.
var scanFailOnPartial bool

// partialGateReason is set, per run, when the finished scan's coverage was
// partial (its reasons, comma-joined); "" when complete or unknown.
var partialGateReason string

// gateEvalErr is the first error met while evaluating a gate this run. A
// gate that could not be evaluated must not read as a pass: failOnGateError
// returns it (exit 1) when no gate tripped.
var gateEvalErr error

// noteGateEvalError records a gate evaluation failure, keeping the first.
func noteGateEvalError(what string, err error) {
	if err == nil || gateEvalErr != nil {
		return
	}
	//vigolium:not-usage evaluation failure (exit 1), not a rejected flag
	gateEvalErr = fmt.Errorf("%s could not be evaluated: %w", what, err)
}

// notePartialCompletion records a partial completion for the partial gate.
func notePartialCompletion(scanUUID string, reasons []string) {
	reason := strings.Join(reasons, ", ")
	if reason == "" {
		reason = "partial coverage"
	}
	if scanUUID != "" {
		reason = scanUUID + ": " + reason
	}
	if partialGateReason == "" {
		partialGateReason = reason
	} else if !strings.Contains(partialGateReason, reason) {
		partialGateReason += "; " + reason
	}
}

// partialGateArmed reports whether a partial completion fails the run.
func partialGateArmed() bool { return scanFailOnPartial || scanFailOn != "" }

// evaluatePartialGate reads the finished scan row's completeness (DB path).
func evaluatePartialGate(repo *database.Repository, scanUUID string) {
	if !partialGateArmed() || repo == nil || scanUUID == "" {
		return
	}
	scan, err := repo.GetScanByUUID(context.Background(), scanUUID)
	// No scan row: the run never created one (a signal during setup, say), so coverage is unknown and the interrupt exit code must win.
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err != nil {
		noteGateEvalError("the partial-coverage gate", err)
		return
	}
	if scan == nil || scan.Completeness != database.CompletenessPartial {
		return
	}
	notePartialCompletion(scanUUID, unionPhaseReasons(scan.PhaseOutcomes))
}

// resetFailOnGate clears the per-run gate state and validates the threshold,
// returning an error for an unknown severity name. Call once at RunE entry.
func resetFailOnGate() error {
	failOnGateTriggered = false
	noteScanStopRequest("")
	partialGateReason = ""
	gateEvalErr = nil
	baselineGate.baseline, baselineGate.ignore, baselineGate.counts = nil, nil, nil
	if err := prepareBaselineGate(context.Background()); err != nil {
		return err
	}
	if scanFailOn == "" {
		return nil
	}
	scanFailOn = strings.ToLower(strings.TrimSpace(scanFailOn))
	if severitiesAtOrAbove(scanFailOn) == nil {
		return usageErrorf("invalid --fail-on %q (want one of: %s)", scanFailOn, strings.Join(severityOrder, ", "))
	}
	return nil
}

// evaluateFailOnGate (DB path) counts findings at or above the threshold for the
// completed scan, scoped to scanUUID when known (precise even on a shared DB)
// and otherwise to the project. Used by the full native-scan pipeline.
//
// Findings an operator or agent dismissed (`finding mark --as false_positive`
// or accepted_risk) do not count: a re-detection keeps its verdict, and a CI
// gate that keeps failing on a finding someone already ruled out teaches people
// to ignore the gate.
func evaluateFailOnGate(repo *database.Repository, projectUUID, scanUUID string, silent bool) {
	if scanFailOn == "" || repo == nil {
		return
	}
	wanted := severitiesAtOrAbove(scanFailOn)
	if wanted == nil {
		return
	}
	n, err := database.NewFindingsQueryBuilder(repo.DB(), database.QueryFilters{
		ProjectUUID:     projectUUID,
		ObservedInScan:  scanUUID,
		Severity:        wanted,
		ExcludeStatuses: database.DismissedFindingStatuses,
	}).Count(context.Background())
	if err != nil {
		noteGateEvalError("the --fail-on gate", err)
		return
	}
	if n == 0 {
		return
	}
	markFailOnTriggered(int(n), silent)
}

// evaluateBaselineGate (DB path) classifies the scan's findings against
// --baseline and the ignore file, records the -j `baseline` counts, and — when
// --fail-on is set — trips it on the NEW, non-ignored findings at or above the
// threshold. Returns false when neither a baseline nor an ignore file applies,
// so the caller runs the plain gate.
func evaluateBaselineGate(repo *database.Repository, projectUUID, scanUUID string, silent bool) bool {
	if repo == nil || (baselineGate.baseline == nil && len(baselineGate.ignore) == 0) {
		return false
	}
	findings, err := database.NewFindingsQueryBuilder(repo.DB(), database.QueryFilters{
		ProjectUUID:     projectUUID,
		ObservedInScan:  scanUUID,
		ExcludeStatuses: database.DismissedFindingStatuses,
	}).Execute(context.Background())
	if err != nil {
		// The gate was attempted: returning false would fall through to the
		// plain gate, whose second query could mask this failure.
		noteGateEvalError("the --fail-on baseline gate", err)
		return true
	}
	current := make([]gateFinding, 0, len(findings))
	for _, f := range findings {
		current = append(current, gateFinding{Hash: f.FindingHash, Severity: f.Severity})
	}
	tripGateOn(classifyForGate(current), silent)
	return true
}

// tripGateOn applies --fail-on to already-classified findings.
func tripGateOn(findings []gateFinding, silent bool) {
	if scanFailOn == "" {
		return
	}
	threshold := severityRank(scanFailOn)
	n := 0
	for _, f := range findings {
		if severityRank(f.Severity) >= threshold {
			n++
		}
	}
	if n > 0 {
		markFailOnTriggered(n, silent)
	}
}

// failOnGateFromEvents (in-memory path) trips the gate when any result event is
// at or above the threshold. Used by the lightweight scan-url / scan-request
// direct path, which holds findings in memory rather than a database.
func failOnGateFromEvents(findings []*output.ResultEvent, silent bool) {
	if baselineGate.baseline != nil || len(baselineGate.ignore) > 0 {
		current := make([]gateFinding, 0, len(findings))
		for _, f := range findings {
			if f != nil {
				current = append(current, gateFinding{Hash: f.ID(), Severity: f.Info.Severity.String()})
			}
		}
		tripGateOn(classifyForGate(current), silent)
		return
	}
	if scanFailOn == "" {
		return
	}
	threshold := severityRank(scanFailOn)
	if threshold == 0 {
		return
	}
	n := 0
	for _, f := range findings {
		if f != nil && severityRank(f.Info.Severity.String()) >= threshold {
			n++
		}
	}
	if n > 0 {
		markFailOnTriggered(n, silent)
	}
}

// withoutDismissed drops the events whose stored finding carries a dismissed
// verdict, so the in-memory gate agrees with the DB gate: a re-detection of a
// finding marked false_positive/accepted_risk keeps its verdict and does not
// trip --fail-on. With no store (or a failed lookup) the events pass through
// unchanged — the gate errs toward failing, never toward a silent pass.
func withoutDismissed(ctx context.Context, repo *database.Repository, projectUUID string, events []*output.ResultEvent) []*output.ResultEvent {
	if scanFailOn == "" || repo == nil || len(events) == 0 {
		return events
	}
	hashes := make([]string, 0, len(events))
	for _, e := range events {
		if e != nil {
			hashes = append(hashes, e.ID())
		}
	}
	// By live hash or by alias (a pre-identity-v2 hash, or a merged duplicate's).
	skip, err := repo.DismissedFindingHashes(ctx, projectUUID, hashes)
	if err != nil || len(skip) == 0 {
		return events
	}
	kept := make([]*output.ResultEvent, 0, len(events))
	for _, e := range events {
		if e != nil && !skip[e.ID()] {
			kept = append(kept, e)
		}
	}
	return kept
}

func markFailOnTriggered(n int, silent bool) {
	failOnGateTriggered = true
	if !silent {
		fmt.Fprintf(os.Stderr, "  %s Fail-on: %s\n",
			terminal.Purple(terminal.SymbolInfo),
			terminal.BoldRed(fmt.Sprintf("%d finding(s) at or above %q", n, scanFailOn)))
	}
}

// failOnGateError returns a non-nil error when --fail-on tripped, so the scan
// exits non-zero. --soft-fail still forces exit 0 (handled in Execute).
//
// Wrapped as a gateError so Execute exits 4 rather than 1: a scan that ran
// cleanly and found a high-severity finding is the OPPOSITE outcome from a scan
// that failed to start, and a consumer that cannot tell them apart either
// ignores real breakage or treats every finding as an outage.
func failOnGateError() error {
	if failOnGateTriggered {
		//vigolium:not-usage gate result (exit 4), not a usage error
		return gateError{err: fmt.Errorf("--fail-on %s: matching findings were found", scanFailOn)}
	}
	// A gate that tripped is a definite answer and stays first; one that could
	// not be evaluated is a failure (exit 1), never a silent pass.
	if gateEvalErr != nil {
		return gateEvalErr
	}
	return nil
}

// withFailOnGate returns the prior error if non-nil, otherwise the fail-on gate
// result, otherwise the partial gate's. Lets a RunE that aggregates per-target
// errors layer the gates on top. Precedence: error (1) > --fail-on gate (4) >
// incomplete (5): a crash outranks findings, and findings outrank a coverage
// gap, because each is the more actionable answer.
func withFailOnGate(prior error) error {
	if prior != nil {
		return prior
	}
	if err := failOnGateError(); err != nil {
		return err
	}
	// A stop request (`scan stop`, REST stop) is an interrupt someone else
	// asked for; say who, so the outcome is not mistaken for a stray signal.
	if by := scanStopRequestedBy(); by != "" {
		return incompleteErrorf(apicontract.CodeInterrupted,
			"the scan was stopped on request (%s); results cover what ran before it", by)
	}
	// A graceful interrupt flushed partial results; it is not a success.
	// Exit 5 with its own code, so the outcome says why the work is short.
	if scanWasInterrupted() {
		return incompleteErrorf(apicontract.CodeInterrupted,
			"the scan was interrupted; results cover what ran before the signal")
	}
	if partialGateArmed() && partialGateReason != "" {
		return incompleteErrorf(apicontract.CodePartial, "scan coverage was partial (%s); --fail-on-partial", partialGateReason)
	}
	return nil
}

// directScanInterrupted records that a direct scan-url / scan-request pass ended
// on a shutdown signal (the runner path reports it via activeScanSignals).
var directScanInterrupted atomic.Bool

// scanWasInterrupted reports whether this invocation's scan stopped on a
// shutdown signal, on either path.
func scanWasInterrupted() bool {
	return activeScanSignals.Interrupted() || directScanInterrupted.Load()
}
