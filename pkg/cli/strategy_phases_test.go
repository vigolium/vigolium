package cli

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/internal/runner"
	"github.com/vigolium/vigolium/pkg/terminal"
)

// phaseVocabularyNames returns the canonical phase names of the runner's phase
// table, in its order. `vigolium strategy -j` emits runner.PhaseVocabulary()
// verbatim, so this is the list the human view is held to.
func phaseVocabularyNames() []string {
	vocab := runner.PhaseVocabulary()
	names := make([]string, 0, len(vocab))
	for _, p := range vocab {
		names = append(names, p.Canonical)
	}
	return names
}

// The human list and the -j list carry the same names in the same order.
func TestStrategyPhaseRowsMatchVocabulary(t *testing.T) {
	rows := strategyPhaseRows()
	got := make([]string, 0, len(rows))
	for _, row := range rows {
		got = append(got, row.Name)
	}
	require.Equal(t, phaseVocabularyNames(), got)
}

// A phase added to the runner's table without a description, or a description
// left behind for a phase that no longer exists, is a failure here rather than
// a blank or missing row in `vigolium strategy`.
func TestStrategyPhaseDescriptionsCoverVocabulary(t *testing.T) {
	canonical := make(map[string]bool)
	for _, name := range phaseVocabularyNames() {
		canonical[name] = true
		assert.NotEmptyf(t, strings.TrimSpace(phaseDescriptions[name]),
			"phase %q is in runner.PhaseVocabulary() but has no entry in phaseDescriptions", name)
	}
	for key := range phaseDescriptions {
		assert.Truef(t, canonical[key],
			"phaseDescriptions has an entry for %q, which is not a canonical phase in runner.PhaseVocabulary()", key)
	}
}

func TestStrategyPhaseNotes(t *testing.T) {
	notes := make(map[string]string)
	for _, row := range strategyPhaseRows() {
		notes[row.Name] = row.Note
	}

	// Phases --only / `vigolium run` accept carry no note.
	for _, name := range []string{"discovery", "probe", "fingerprint", "extension", "targeted-respider"} {
		require.Containsf(t, notes, name, "phase %q missing from strategyPhaseRows()", name)
		assert.Emptyf(t, notes[name], "phase %q is accepted by --only and should carry no note", name)
	}

	// Steps the plan schedules itself, which --skip can still turn off.
	for _, name := range []string{"harvest-probe", "param-mining", "preflight"} {
		require.Containsf(t, notes, name, "phase %q missing from strategyPhaseRows()", name)
		assert.Containsf(t, notes[name], "--skip only", "note for phase %q", name)
	}

	// seed is scheduled by the plan and neither --only nor --skip names it.
	require.Contains(t, notes, "seed")
	assert.Equal(t, "scheduled automatically", notes["seed"])
}

func TestPrintStrategyPhasesListsEveryPhase(t *testing.T) {
	out := terminal.StripANSI(captureStdout(t, printStrategyPhases))
	require.Contains(t, out, "Available phases:")

	// A phase row is "  <symbol> <name>[ (note)]"; its description is indented
	// deeper. Reading the name field of each row, rather than searching the
	// whole output, keeps "probe" from being satisfied by "harvest-probe" and
	// "discovery" by a description that mentions it.
	listed := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue
		}
		if fields := strings.Fields(line); len(fields) >= 2 {
			listed[fields[1]] = true
		}
	}
	for _, name := range phaseVocabularyNames() {
		assert.Truef(t, listed[name], "phase %q has no row in the `vigolium strategy` phase list:\n%s", name, out)
	}
}
