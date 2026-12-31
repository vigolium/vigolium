package surface_scoring

import "github.com/vigolium/vigolium/pkg/types/severity"

const (
	ModuleID    = "surface-scoring"
	ModuleName  = "Attack Surface Scoring"
	ModuleShort = "Deterministic per-record attack-surface score (0-100) and technology stack"
)

var (
	ModuleDesc = `**What it means:** A prioritization signal, not a vulnerability. Each record scores 0-100 as a weighted sum: what the page is (admin tool, debug page, leaked file, diagnostics, API docs, VPN gateway, login, upload), what input the request carried, and smaller hints from its shape and headers. A page with nothing to look at (WAF block, parked domain, default page, maintenance, not found, empty) is capped near zero.

**How it's exploited:** No direct exploit. The score lands in ` + "`http_records.surface_score`" + `, with what earned it in ` + "`surface_reasons`" + `, so an analyst or agent can rank the corpus by attackable surface, absolute and comparable across hosts and scans. The same pass writes the host's detected stack to ` + "`http_records.technology`" + `.

**Fix:** No remediation required.`

	ModuleConfirmation = "Always emitted as record metadata; the score is derived from the request and response's own properties plus the host's detected tech stack"
	ModuleSeverity     = severity.Info
	ModuleConfidence   = severity.Certain
	ModuleTags         = []string{"behavior-analysis", "light"}
)
