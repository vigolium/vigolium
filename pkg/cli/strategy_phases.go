package cli

import (
	"fmt"

	"github.com/vigolium/vigolium/internal/runner"
	"github.com/vigolium/vigolium/pkg/terminal"
)

// phaseDescriptions is the one-line description `vigolium strategy` prints
// for each phase. The NAMES are not listed here on purpose: they come from
// runner.PhaseVocabulary(), the single phase table, and
// TestStrategyPhaseDescriptionsCoverVocabulary fails when a phase there has
// no description (or a description names a phase that no longer exists).
var phaseDescriptions = map[string]string{
	"ingestion":          "Ingest inputs (URLs, OpenAPI specs, Burp exports and others) into the database; runs in the background",
	"probe":              "One request per target with passive modules only, no content discovery (an httpx-style host sweep)",
	"fingerprint":        "A bounded set of reads per origin whose conclusions are stored as host facts",
	"discovery":          "Enumerate directories, files and hidden endpoints with the Deparos content discovery engine",
	"external-harvest":   "Gather known URLs from third-party archives (Wayback Machine, Common Crawl, AlienVault OTX); never contacts the target",
	"spidering":          "Crawl the target in a headless browser to find dynamic content and JavaScript-driven routes",
	"known-issue-scan":   "Run Nuclei templates plus in-process secret detection",
	"dynamic-assessment": "Run the active, passive and extension modules against the recorded traffic",
	"extension":          "Run only the custom extensions (or, with --skip, turn them off for the run)",
	"heuristics-check":   "Fetch each target's root page and classify it to decide whether spidering is worthwhile",
	"port-sweep":         "Find extra web services on alternate ports of the target hosts",
	"harvest-probe":      "Check harvested URLs against the live target so later phases scan only those that still answer",
	"targeted-respider":  "Re-crawl the rich/SPA routes that discovery surfaced after the first browser crawl",
	"param-mining":       "Discover hidden parameters on the scan's dynamic endpoints for the assessment to test",
	"seed":               "Store the CLI targets as records when discovery/ingestion is skipped",
	"preflight":          "Reachability check: one GET per admitted target before any phase runs",
}

// strategyPhaseRow is one line of the human phase list.
type strategyPhaseRow struct {
	Name        string
	Description string
	// Note says how the phase can be selected when it is not a plain
	// --only / run phase ("" for those).
	Note string
}

// strategyPhaseRows builds the human phase list from runner.PhaseVocabulary(),
// the same table the -j view emits, so the two cannot disagree about which
// phases exist.
func strategyPhaseRows() []strategyPhaseRow {
	vocab := runner.PhaseVocabulary()
	rows := make([]strategyPhaseRow, 0, len(vocab))
	for _, p := range vocab {
		row := strategyPhaseRow{Name: p.Canonical, Description: phaseDescriptions[p.Canonical]}
		switch {
		case p.OnlyAccepted:
			// selectable with --only / `vigolium run`
		case p.Skippable:
			row.Note = "scheduled automatically; --skip only"
		default:
			row.Note = "scheduled automatically"
		}
		rows = append(rows, row)
	}
	return rows
}

// printStrategyPhases prints the phase list of `vigolium strategy`.
func printStrategyPhases() {
	fmt.Printf("%s %s\n", bInfo(), terminal.Blue("Available phases:"))
	for _, row := range strategyPhaseRows() {
		name := terminal.Blue(row.Name)
		if row.Note != "" {
			name += " " + terminal.Gray("("+row.Note+")")
		}
		fmt.Printf("  %s %s\n", bList(), name)
		if row.Description != "" {
			fmt.Printf("    %s\n", terminal.White(row.Description))
		}
	}
}
