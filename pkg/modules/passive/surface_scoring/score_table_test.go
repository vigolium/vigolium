package surface_scoring

import (
	"strings"
	"testing"
)

// TestScoreTable prints every archetype's score (go test -run ScoreTable -v).
func TestScoreTable(t *testing.T) {
	for _, a := range archetypes {
		score, reasons := IngestScore(a.item(t))
		t.Logf("SCORE %-22s %3d %s", a.name, score, strings.Join(reasons, ","))
	}
}
