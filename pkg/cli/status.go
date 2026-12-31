package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/internal/runner"
	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/contract"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/terminal"
	"github.com/vigolium/vigolium/pkg/utils/textutil"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "One-screen orientation: database, project, scope, running scans, counts, proxy",
	Long: `Print where vigolium stands, in one small document (under 2 KB with -j):
the database it reads and the project selected (and where that selection
came from), how many scope rules each scope component has, up to 5 running
scans with their liveness, record/finding/scan counts for the project, the
proxy requests would go through (and where it came from), and whether an
installed copy of the agent skill is stale.

It makes no network calls and runs no tool checks; 'vigolium doctor' does
those.`,
	Example: FormatExamples(
		"# Orientation for a coding agent",
		"vigolium status -j",
	),
	Args: cobra.NoArgs,
	RunE: runStatus,
}

func init() {
	rootCmd.AddCommand(statusCmd)
	registerCommandSchema(contract.Command{Name: "status", Item: statusView{}, ItemsKind: contract.ItemsObject,
		Description: "Orientation: database path, project and its source, scope rule counts per component, up to 5 running scans with liveness, record/finding/scan counts, the effective proxy and its source, skill staleness. No network calls."})
}

// statusRunningLimit caps the running scans listed.
const statusRunningLimit = 5

// statusView is the one item `status -j` reports. Kept small on purpose: it is
// the first thing an agent reads.
type statusView struct {
	DBPath        string `json:"db_path"`
	DBError       string `json:"db_error,omitempty"`
	ProjectUUID   string `json:"project_uuid"`
	ProjectName   string `json:"project_name,omitempty"`
	ProjectSource string `json:"project_source"`
	// Scope counts the include/exclude rules of each scope component that
	// differs from "everything in scope".
	Scope         statusScopeView   `json:"scope"`
	Running       []statusRunScan   `json:"running"`
	RunningTotal  int               `json:"running_total"`
	Counts        *statusCountsView `json:"counts"`
	Proxy         statusProxyView   `json:"proxy"`
	SkillStale    bool              `json:"skill_stale"`
	ConfigPath    string            `json:"config_path"`
	SessionsDir   string            `json:"sessions_dir"`
	GeneratedHint string            `json:"hint,omitempty"`
}

type statusScopeView struct {
	OriginMode string `json:"origin_mode"`
	// Components maps a component (host, path, status_code, …) to its
	// non-default rule counts; a component with only the default include-all
	// rule is absent.
	Components map[string]statusRuleCount `json:"components"`
	Methods    []string                   `json:"methods,omitempty"`
}

type statusRuleCount struct {
	Include int `json:"include"`
	Exclude int `json:"exclude"`
}

type statusRunScan struct {
	ScanUUID        string `json:"scan_uuid"`
	Target          string `json:"target,omitempty"`
	EffectiveStatus string `json:"effective_status"`
	Phase           string `json:"phase,omitempty"`
	LastWriteAt     string `json:"last_write_at,omitempty"`
	PID             int    `json:"pid,omitempty"`
}

type statusCountsView struct {
	Records  int `json:"records"`
	Findings int `json:"findings"`
	Scans    int `json:"scans"`
}

type statusProxyView struct {
	// URL is the proxy with any credentials redacted, "" for a direct
	// connection.
	URL    string `json:"url"`
	Source string `json:"source"`
}

// statusTimeout bounds the store reads of one status.
const statusTimeout = 10 * time.Second

func runStatus(cmd *cobra.Command, _ []string) error {
	defer syncLogger()
	defer closeDatabaseOnExit()

	view, err := buildStatusView(statusTimeout)
	if err != nil {
		return err
	}
	if globalJSON {
		return emitObject(cmd, "", view, withDBPath(view.DBPath), withProjectScope(view.ProjectUUID))
	}
	printStatusHuman(os.Stdout, view)
	return nil
}

// buildStatusView reads where vigolium stands. A store that cannot be opened
// is reported in the view (DBError), not as an error.
func buildStatusView(timeout time.Duration) (statusView, error) {
	settings, err := clicommon.LoadSettings(globalConfig)
	if err != nil {
		return statusView{}, err
	}
	view := statusView{
		Running:     []statusRunScan{},
		Scope:       statusScopeOf(settings.Scope),
		ConfigPath:  config.ContractPath(effectiveConfigPath()),
		SessionsDir: config.ContractPath(settings.ScanningStrategy.ScanLogs.EffectiveSessionsDir()),
		SkillStale:  doctorSkillStale(),
	}
	route, pSource := effectiveProxy(globalProxy)
	view.Proxy = statusProxyView{URL: route.Redacted(), Source: pSource}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	db, dbErr := openReadDB(globDBSkipSet{Records: false})
	projectUUID := ""
	if dbErr == nil {
		if !statelessReadRequested() {
			if projectUUID, err = resolveProjectUUID(); err != nil {
				return statusView{}, err
			}
		}
		view.DBPath = config.ContractPath(resolvedReadDBPath())
		repo := database.NewRepository(db)
		if p := clicommon.ResolvedProject(); p != nil && p.UUID == projectUUID {
			view.ProjectName = p.Name
		} else if projectUUID != "" {
			if p, err := repo.GetProjectByUUID(ctx, projectUUID); err == nil && p != nil {
				view.ProjectName = p.Name
			}
		}
		view.Counts = statusCounts(ctx, db, projectUUID)
		view.Running, view.RunningTotal = statusRunning(ctx, repo, projectUUID, settings.ScanningStrategy.ScanLogs.EffectiveSessionsDir())
	} else {
		view.DBError = dbErr.Error()
	}
	view.ProjectUUID = projectUUID
	view.ProjectSource, _ = currentProjectSource()
	if view.SkillStale {
		view.GeneratedHint = "an installed agent skill is stale: vigolium doctor --fix --only skill"
	}
	return view, nil
}

// statusScopeOf counts the non-default rules per scope component.
func statusScopeOf(s config.ScopeConfig) statusScopeView {
	out := statusScopeView{OriginMode: s.CLIOriginMode, Components: map[string]statusRuleCount{}, Methods: s.Methods}
	if out.OriginMode == "" {
		out.OriginMode = "balanced"
	}
	for name, r := range map[string]config.ScopeRule{
		"host": s.Host, "path": s.Path, "status_code": s.StatusCode,
		"request_content_type": s.RequestContentType, "response_content_type": s.ResponseContentType,
		"request_string": s.RequestString, "response_string": s.ResponseString,
	} {
		inc := 0
		for _, v := range r.Include {
			if strings.TrimSpace(v) != "*" && strings.TrimSpace(v) != "" {
				inc++
			}
		}
		if inc == 0 && len(r.Exclude) == 0 {
			continue
		}
		out.Components[name] = statusRuleCount{Include: inc, Exclude: len(r.Exclude)}
	}
	return out
}

// statusCounts is three plain COUNT queries, scoped to the project.
func statusCounts(ctx context.Context, db *database.DB, projectUUID string) *statusCountsView {
	count := func(model any, where ...string) func() int {
		return func() int {
			q := db.NewSelect().Model(model)
			if projectUUID != "" {
				q = q.Where("project_uuid = ?", projectUUID)
			}
			for _, w := range where {
				q = q.Where(w, database.RecordKindFinding)
			}
			n, err := q.Count(ctx)
			if err != nil {
				return -1
			}
			return int(n)
		}
	}
	// Findings are confirmed findings only, as GetProjectStats counts them:
	// candidates and observations share the table.
	queries := []func() int{
		count((*database.HTTPRecord)(nil)),
		count((*database.Finding)(nil), "(record_kind IS NULL OR record_kind = '' OR record_kind = ?)"),
		count((*database.Scan)(nil)),
	}
	got := make([]int, len(queries))
	var wg sync.WaitGroup
	for i, q := range queries {
		wg.Go(func() { got[i] = q() })
	}
	wg.Wait()
	return &statusCountsView{Records: got[0], Findings: got[1], Scans: got[2]}
}

// statusRunning lists up to statusRunningLimit scans whose row says running,
// with the shared liveness verdict.
func statusRunning(ctx context.Context, repo *database.Repository, projectUUID, sessionsDir string) ([]statusRunScan, int) {
	rows, err := repo.ListRunningScans(ctx, projectUUID)
	if err != nil {
		return []statusRunScan{}, 0
	}
	out := []statusRunScan{}
	shown := rows
	if len(shown) > statusRunningLimit {
		shown = shown[:statusRunningLimit]
	}
	lastLogs := lastScanLogTimes(ctx, repo, shown)
	for _, s := range shown {
		statusFile := runner.SessionStatusPath(sessionsDir, s.UUID)
		lv := sessionLiveness(s, statusFile, resolveSessionLogPath(filepath.Join(sessionsDir, s.UUID)), lastLogs[s.UUID])
		item := statusRunScan{ScanUUID: s.UUID, Target: textutil.TruncateUTF8Ellipsis(s.Target, 80, "..."),
			EffectiveStatus: effectiveStatus(s.Status, s.ErrorMessage, lv), Phase: s.CurrentPhase, PID: s.PID}
		if t := formatLivenessTime(lv.LastWriteAt); t != nil {
			item.LastWriteAt = *t
		}
		out = append(out, item)
	}
	return out, len(rows)
}

func printStatusHuman(w io.Writer, v statusView) {
	db := v.DBPath
	if db == "" {
		db = "unavailable (" + v.DBError + ")"
	}
	_, _ = fmt.Fprintf(w, "%-10s %s\n", "database", db)
	project := v.ProjectUUID
	if v.ProjectName != "" {
		project = v.ProjectName + " (" + v.ProjectUUID + ")"
	}
	_, _ = fmt.Fprintf(w, "%-10s %s [%s]\n", "project", project, v.ProjectSource)
	if len(v.Scope.Components) == 0 {
		_, _ = fmt.Fprintf(w, "%-10s everything (origin mode %s)\n", "scope", v.Scope.OriginMode)
	} else {
		var parts []string
		for name, c := range v.Scope.Components {
			parts = append(parts, fmt.Sprintf("%s +%d/-%d", name, c.Include, c.Exclude))
		}
		_, _ = fmt.Fprintf(w, "%-10s %s (origin mode %s)\n", "scope", strings.Join(parts, ", "), v.Scope.OriginMode)
	}
	if v.Counts != nil {
		_, _ = fmt.Fprintf(w, "%-10s %d records, %d findings, %d scans\n", "counts", v.Counts.Records, v.Counts.Findings, v.Counts.Scans)
	}
	_, _ = fmt.Fprintf(w, "%-10s %d\n", "running", v.RunningTotal)
	for _, r := range v.Running {
		_, _ = fmt.Fprintf(w, "  %s %s %s %s\n", r.ScanUUID, r.EffectiveStatus, r.Phase, r.Target)
	}
	proxy := "direct"
	if v.Proxy.URL != "" {
		proxy = v.Proxy.URL + " (" + v.Proxy.Source + ")"
	}
	_, _ = fmt.Fprintf(w, "%-10s %s\n", "proxy", proxy)
	if v.SkillStale {
		_, _ = fmt.Fprintf(w, "%s %s\n", terminal.WarningSymbol(), v.GeneratedHint)
	}
}
