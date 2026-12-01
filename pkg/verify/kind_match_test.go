package verify

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/output"
	"github.com/vigolium/vigolium/pkg/types/severity"
)

// A Suspect/Tentative lead stored as a finding by an older version re-runs as
// a candidate. That is the same lead, so it must still match; any other kind
// mismatch must not.
func TestMatches_LeadStoredAsFindingStillMatches(t *testing.T) {
	const url = "https://x.test/a?id=1"
	p := &Plan{finding: &database.Finding{
		ModuleID:   "m",
		RecordKind: database.RecordKindFinding,
		URL:        url,
	}}
	lead := output.Info{Severity: severity.Suspect, Confidence: severity.Tentative}

	assert.True(t, p.matches(&output.ResultEvent{
		ModuleID: "m", URL: url, RecordKind: output.RecordKindCandidate, Info: lead,
	}), "a lead re-run as a candidate is the stored finding")

	assert.False(t, p.matches(&output.ResultEvent{
		ModuleID: "m", URL: url, RecordKind: output.RecordKindCandidate,
		Info: output.Info{Severity: severity.High, Confidence: severity.Firm},
	}), "a candidate that is not a lead keeps the kind mismatch")

	assert.False(t, p.matches(&output.ResultEvent{
		ModuleID: "other", URL: url, RecordKind: output.RecordKindCandidate, Info: lead,
	}), "another module's lead is not this finding")

	assert.True(t, p.matches(&output.ResultEvent{ModuleID: "m", URL: url}),
		"a finding re-run as a finding still matches")
}
