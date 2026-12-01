package core

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/vigolium/vigolium/pkg/output"
	"github.com/vigolium/vigolium/pkg/types/severity"
)

// A Tentative finding above Suspect is clamped to Suspect at emit time, with
// the module's claim kept in Metadata; a waived module and a Firm finding are
// untouched.
func TestEmitResult_ClampsTentative(t *testing.T) {
	var got []*output.ResultEvent
	e, _ := newTestExecutor(ExecutorConfig{}, nil)
	e.cfg.OnResult = func(r *output.ResultEvent) { got = append(got, r) }

	emit := func(module string, sev severity.Severity, conf severity.Confidence) *output.ResultEvent {
		r := &output.ResultEvent{ModuleID: module, URL: "https://x.test/" + module,
			Info: output.Info{Name: module, Severity: sev, Confidence: conf}}
		e.emitResult(context.Background(), r, nil, nil)
		return r
	}

	r := emit("some-module", severity.High, severity.Tentative)
	if r.Info.Severity != severity.Suspect {
		t.Fatalf("severity = %v, want Suspect", r.Info.Severity)
	}
	if r.Metadata["claimed_severity"] != "high" {
		t.Fatalf("claimed_severity = %v, want high", r.Metadata["claimed_severity"])
	}

	if r := emit("xss-light-url-params", severity.Low, severity.Tentative); r.Info.Severity != severity.Low {
		t.Fatalf("waived module clamped to %v", r.Info.Severity)
	}
	if r := emit("other-module", severity.High, severity.Firm); r.Info.Severity != severity.High {
		t.Fatalf("Firm finding clamped to %v", r.Info.Severity)
	}
}

// A result a module files at Suspect + Tentative without naming a record kind
// is an unproven lead and is emitted as a candidate. An explicit kind wins, and
// a result that reads Suspect only because it was clamped stays a finding.
func TestEmitResult_SuspectTentativeLeadIsCandidate(t *testing.T) {
	e, _ := newTestExecutor(ExecutorConfig{}, nil)
	var findings, candidates int
	e.cfg.OnResult = func(*output.ResultEvent) { findings++ }
	e.cfg.OnCandidate = func(*output.ResultEvent) { candidates++ }

	tests := []struct {
		name           string
		sev            severity.Severity
		conf           severity.Confidence
		kind           output.RecordKind // as set by the module; "" = unset
		wantKind       output.RecordKind
		wantSeverity   severity.Severity
		wantGrade      output.EvidenceGrade
		wantClaimed    string // Metadata["claimed_severity"], "" = absent
		wantFindings   int    // OnResult calls
		wantCandidates int    // OnCandidate calls
	}{
		{
			name: "lead without a kind becomes a candidate",
			sev:  severity.Suspect, conf: severity.Tentative,
			wantKind: output.RecordKindCandidate, wantSeverity: severity.Suspect,
			wantGrade: output.EvidenceGradeCandidate, wantCandidates: 1,
		},
		{
			name: "explicit finding kind wins",
			sev:  severity.Suspect, conf: severity.Tentative, kind: output.RecordKindFinding,
			wantKind: output.RecordKindFinding, wantSeverity: severity.Suspect, wantFindings: 1,
		},
		{
			name: "explicit observation kind wins",
			sev:  severity.Suspect, conf: severity.Tentative, kind: output.RecordKindObservation,
			wantKind: output.RecordKindObservation, wantSeverity: severity.Suspect,
		},
		{
			name: "clamped from High stays a finding",
			sev:  severity.High, conf: severity.Tentative,
			wantKind: output.RecordKindFinding, wantSeverity: severity.Suspect,
			wantClaimed: "high", wantFindings: 1,
		},
		{
			name: "Suspect with Firm confidence stays a finding",
			sev:  severity.Suspect, conf: severity.Firm,
			wantKind: output.RecordKindFinding, wantSeverity: severity.Suspect, wantFindings: 1,
		},
		{
			name: "Info with Tentative confidence stays a finding",
			sev:  severity.Info, conf: severity.Tentative,
			wantKind: output.RecordKindFinding, wantSeverity: severity.Info, wantFindings: 1,
		},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, candidates = 0, 0
			// Matched carries the URL as assignModuleInfo would set it: it is the
			// part of the content identity that keeps the rows distinct findings,
			// so the in-run identity dedup does not merge one row into another.
			url := fmt.Sprintf("https://x.test/lead/%d", i)
			r := &output.ResultEvent{
				ModuleID:   "lead-module",
				URL:        url,
				Matched:    url,
				RecordKind: tt.kind,
				Info:       output.Info{Name: "lead", Severity: tt.sev, Confidence: tt.conf},
			}
			e.emitResult(context.Background(), r, nil, nil)

			assert.Equal(t, tt.wantKind, r.RecordKind, "record kind after emit")
			assert.Equal(t, tt.wantSeverity, r.Info.Severity, "severity after emit")
			assert.Equal(t, tt.wantGrade, r.EvidenceGrade, "evidence grade after emit")
			claimed, _ := r.Metadata["claimed_severity"].(string)
			assert.Equal(t, tt.wantClaimed, claimed, "claimed_severity")
			assert.Equal(t, tt.wantFindings, findings, "OnResult calls")
			assert.Equal(t, tt.wantCandidates, candidates, "OnCandidate calls")
		})
	}
}
