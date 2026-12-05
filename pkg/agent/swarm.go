package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/agent/agenttypes"
	agentprompt "github.com/vigolium/vigolium/pkg/agent/prompt"
	"github.com/vigolium/vigolium/pkg/agentbrowser"
	"github.com/vigolium/vigolium/pkg/audit/claudecost"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/olium"
	"github.com/vigolium/vigolium/pkg/olium/skill"

	"go.uber.org/zap"
)

// SwarmConfig configures an agent swarm run.
type SwarmConfig struct {
	// Inputs: raw input strings (URL, curl, raw HTTP, Burp XML, or record UUID)
	Inputs    []string  // raw input strings
	InputType InputType // explicit type (auto-detected if empty)

	// Source analysis
	SourcePath  string                  // path to application source code (triggers source analysis phase)
	Files       []string                // specific files to include (relative to SourcePath)
	DiffContext *agenttypes.DiffContext // non-nil when --diff or --last-commits was provided

	// Custom instruction
	Instruction string // user-provided custom instruction appended to agent prompts

	// ForceExtensions forces the Phase-2 extension agent to run even when the
	// plan agent decides built-in modules are sufficient. Bound to --with-extensions
	// on the CLI. Has no effect when DryRun is true (DryRun still skips Phase 2).
	ForceExtensions bool

	// Skill selection (planner-driven loading overrides)
	SkillNames    []string // --skill: force-include these skills, bypassing planner judgement
	SkillTags     []string // --skill-tag: force-include every skill carrying one of these tags
	NoSkillFilter bool     // --no-skill-filter: load the full skill set, ignore planner selection

	// Scanning parameters
	VulnType         string   // optional: focus on specific vulnerability type
	Focus            string   // optional: broad strategic hint (e.g. "API injection", "auth bypass")
	ModuleNames      []string // optional: explicit module IDs to use
	OnlyPhase        string   // isolate a single phase (empty = all phases)
	SkipPhases       []string // skip specific phases (empty = skip none)
	MaxIterations    int      // max triage-rescan loops (default 3)
	BatchConcurrency int      // max parallel master agent batches (0 = default 3)
	MaxMasterRetries int      // max master agent retries on parse failure (0 = default 3)
	SAMaxConcurrency int      // max parallel source analysis sub-agents (0 = default 3)

	// Agent
	AgentName          string
	DryRun             bool
	ShowPrompt         bool   // print rendered prompts to stderr before executing
	SourceAnalysisOnly bool   // run only source analysis phase and exit
	CodeAudit          bool   // enable AI security code audit phase (--code-audit)
	Browser            bool   // enable agent-browser integration (always on for swarm; no --browser flag)
	Auth               bool   // run browser-based auth phase before discovery (--browser-auth)
	Credentials        string // optional credentials for the browser auth phase (extracted from the prompt)
	CredentialSets     []agenttypes.IntentCredentialSet
	AuthRequired       bool
	RequiresBrowser    bool
	BrowserStartURL    string
	FocusRoutes        []string

	// Context truncation
	MaxResponseBodyBytes int // max response body size in context; 0 = default 4096
	MaxPlanRecords       int // max records sent to plan agent; 0 = no cap (ship the full surface)

	// Tuning: batching, probing, retries
	MasterBatchSize  int           // max records per master agent batch; 0 = default 5
	ProbeConcurrency int           // max parallel probe requests; 0 = default 10
	ProbeTimeout     time.Duration // per-request probe timeout; 0 = default 10s
	MaxProbeBodySize int           // max response body bytes during probing; 0 = default 2MB

	// ReconExtraHeaders, when set, is injected onto every recon probe
	// (and into the prompt-context's TechStack rendering). Populated by
	// the CLI from --cookie / --header / --auth-config so that recon
	// fingerprints authenticated pages instead of the public landing.
	ReconExtraHeaders map[string]string

	// Project/scan

	ProjectUUID string
	ScanUUID    string

	// Session directory base path for agent artifacts
	SessionsDir string

	// SessionDir is the pre-created session directory for this run.
	// When set, the swarm runner uses it directly instead of creating one.
	SessionDir string

	// AgenticScanUUID overrides the auto-generated agent run UUID.
	// When set (e.g. by CLI), the swarm runner uses this UUID for the DB record,
	// ensuring it matches the pre-created session directory name.
	AgenticScanUUID string

	// ResumeDir is the session directory of a previous run to resume from.
	// When set, the swarm runner loads the checkpoint and skips completed phases.
	ResumeDir string

	// Streaming
	StreamWriter     io.Writer
	Verbose          bool // when true, agent calls render a per-tool result preview alongside the standard one-liner
	ProgressCallback func(ProgressEvent)

	// ScanFunc runs the scan with the given module filters and extensions.
	ScanFunc ScanFunc

	// DiscoverFunc runs native discovery+spidering before master agent planning.
	// When set, the swarm runner executes discovery and feeds discovered records
	// into the master agent alongside the original inputs.
	DiscoverFunc func(ctx context.Context) error

	// SourceAnalysisCallback is called after source analysis completes to allow
	// the caller to process session config (e.g., convert to auth-config.yaml)
	// and extensions before the scan phase.
	SourceAnalysisCallback func(result *SourceAnalysisResult) error

	// BrowserAuthCallback is fired after the browser-based auth phase writes
	// an auth-config.yaml to the session dir. The CLI uses this to thread
	// the captured session into the discovery + scan funcs so the native
	// spider (and downstream scan) crawl post-login surface. Empty path =
	// auth phase ran but produced no config; the caller may treat that as
	// a soft failure.
	BrowserAuthCallback func(authConfigPath string) error

	// PhaseCallback is called when a swarm phase starts.
	PhaseCallback func(phase string)

	// Audit is the background-audit cfg slot — backed by either audit or
	// piolium per AuditHarness. Requires SourcePath to be non-empty. Field
	// name is legacy; the runtime is harness-agnostic.
	// Run budgets (--max-commands / --token-budget / --max-cost-usd): caps on
	// the cumulative tool calls, input+output tokens and estimated USD cost
	// across every agent call of the run (Engine.SetRunBudget). Zero = no cap.
	// Hitting one stops the run with SwarmResult.BudgetStop set and the
	// agentic_scans row at "budget_exhausted".
	MaxCommands int
	TokenBudget int64
	MaxCostUSD  float64

	// SkipPreflight skips the provider ping before the first phase
	// (--no-preflight). The ping's deadline is agent.olium.preflight_timeout.
	SkipPreflight bool

	Audit *config.AuditAgentConfig

	// AuditHarness selects which harness backs the Audit cfg. Zero-valued
	// defaults to audit for backward compat.
	AuditHarness HarnessSpec
}

// Prompt template constants for the agent swarm mode.
const (
	SwarmPromptPlan       = "agent-swarm-plan"
	SwarmPromptExtensions = "agent-swarm-extensions"
	SwarmPromptCodeAudit  = "swarm-code-audit"
	SwarmPromptTriage     = "agent-swarm-triage"
	SwarmPromptAuth       = "agent-swarm-auth"
)

// SwarmRunner orchestrates AI-guided targeted vulnerability scanning.
type SwarmRunner struct {
	engine *Engine
	repo   *database.Repository

	// skills is the full skill registry loaded once at the start of Run
	// (~/.vigolium/skills + project scopes + embedded). The plan phase sees
	// the full menu; the triage phase gets a planner-filtered subset. nil when
	// loading failed — phases then run without skills.
	skills *skill.Registry

	// extensionCache memoises successful runExtensionAgent results within
	// a process lifetime, keyed by a hash of (target + focus areas +
	// module tags). Keeps repeat planner runs on the same target — e.g.
	// rescan loops, batched fan-out, or two `vigolium agent swarm` calls
	// against the same site in one shell session — from re-invoking the
	// extension LLM round when the plan inputs haven't materially changed.
	extensionCache sync.Map // map[string]extensionCacheEntry
}

// extensionCacheEntry is a stored result from a successful extension-agent
// call. RawOutput is preserved so the merged plan's transcript stays
// faithful even on cache hits.
type extensionCacheEntry struct {
	Plan      *SwarmPlan
	RawOutput string
}

type swarmRecordStats struct {
	Initial   int
	Source    int
	Discovery int
}

// NewSwarmRunner creates a swarm runner.
func NewSwarmRunner(engine *Engine, repo *database.Repository) *SwarmRunner {
	return &SwarmRunner{
		engine: engine,
		repo:   repo,
	}
}

// selectTriageSkills computes the planner-filtered skill registry handed to
// the triage agent: the plan's recommended_skills unioned with the always-on
// set and any operator override (--skill / --skill-tag), or the full set under
// --no-skill-filter. Returns nil when no skills are loaded. Emits a one-line
// summary of the selection to stderr so the operator sees what triage will use.
func (s *SwarmRunner) selectTriageSkills(cfg SwarmConfig, result *SwarmResult) *skill.Registry {
	if s.skills == nil || s.skills.Len() == 0 {
		return nil
	}
	var picks []string
	if result != nil && result.SwarmPlan != nil {
		picks = result.SwarmPlan.RecommendedSkills
	}
	var alwaysOn []string
	if s.engine != nil && s.engine.settings != nil {
		alwaysOn = s.engine.settings.Agent.Olium.EffectiveAlwaysOnSkills()
	}
	sel, warnings := s.skills.Select(skill.SelectOptions{
		Picks:         picks,
		AlwaysOn:      alwaysOn,
		Forced:        cfg.SkillNames,
		ForcedTags:    cfg.SkillTags,
		DisableFilter: cfg.NoSkillFilter,
	})
	for _, w := range warnings {
		zap.L().Warn(w)
	}
	if sel == nil || sel.Len() == 0 {
		return sel
	}
	fmt.Fprintf(os.Stderr, "[swarm] triage loading %d of %d skill(s): %s\n",
		sel.Len(), s.skills.Len(), strings.Join(sel.Names(), ", "))
	return sel
}

// persistPhase updates the agent run's current phase in the database.
func (s *SwarmRunner) persistPhase(ctx context.Context, agenticScan *database.AgenticScan) {
	if s.repo != nil {
		if err := s.repo.UpdateAgenticScanInProject(ctx, agenticScan, agenticScan.ProjectUUID); err != nil {
			zap.L().Debug("Failed to persist phase update", zap.Error(err))
		}
	}
}

// probeConfig returns a ProbeConfig from the swarm's tuning parameters.
func (cfg *SwarmConfig) probeConfig() ProbeConfig {
	return ProbeConfig{
		Concurrency: cfg.ProbeConcurrency,
		Timeout:     cfg.ProbeTimeout,
		MaxBodySize: cfg.MaxProbeBodySize,
	}
}

// Run executes the full agent swarm pipeline.
func (s *SwarmRunner) Run(ctx context.Context, cfg SwarmConfig) (*SwarmResult, error) {
	start := time.Now()

	// One agent-browser scope for every phase, so the auth phase's browser
	// outlives it (pkg/agentbrowser).
	ctx, endBrowsers := agentbrowser.Begin(ctx, s.engine.browserBinary())
	defer endBrowsers()

	// Set up context cache for DB enrichment across phases. ttl=0 means
	// entries live for the full run; we explicitly InvalidateContextCache
	// after phases that mutate findings/records (native scan, rescan), which
	// is the only real staleness window. A short TTL would just guarantee
	// misses on a multi-minute swarm.
	if s.engine != nil {
		s.engine.SetContextCache(agentprompt.NewContextCache(0))
	}

	if cfg.MaxIterations <= 0 {
		cfg.MaxIterations = 3
	}
	// Resolve tuning defaults
	if cfg.MasterBatchSize <= 0 {
		cfg.MasterBatchSize = 5
	}
	// Resolve agent name to default if empty — ensures the DB record has the effective name
	if cfg.AgentName == "" && s.engine != nil && s.engine.settings != nil {
		cfg.AgentName = s.engine.settings.Agent.DefaultAgent
	}

	// Load the skill registry once for the whole run. The plan phase sees the
	// full menu and selects a subset (plan.recommended_skills); the triage
	// phase loads the planner-selected subset plus the always-on set. includeUser
	// surfaces ~/.vigolium/skills/. Loading is best-effort — a failure just runs
	// the phases without skills.
	s.skills, _ = olium.LoadSkillsFor(true)
	if s.skills != nil && s.skills.Len() > 0 {
		fmt.Fprintf(os.Stderr, "[swarm] %d skills available (planner selects a subset for triage)\n", s.skills.Len())
	}
	var protocol, model string
	if s.engine != nil && s.engine.settings != nil {
		protocol, model = s.engine.settings.Agent.BackendMeta()
	}
	// Create agent run record — use pre-assigned UUID if provided (e.g. from CLI session dir)
	agenticScanUUID := cfg.AgenticScanUUID
	if agenticScanUUID == "" {
		agenticScanUUID = uuid.New().String()
	}
	// Ensure a run-unique native scan_uuid. Scan callbacks receive it via
	// ScanRequest.ScanUUID and tag the native scan's findings with it, so the
	// pipeline can stamp agentic_scan_uuid onto exactly this run's findings and
	// scope its finding counts to the run rather than the whole project. Empty
	// slips through when a caller (e.g. the server) didn't pin one.
	if cfg.ScanUUID == "" {
		cfg.ScanUUID = uuid.New().String()
	}
	agenticScan := &database.AgenticScan{
		UUID:        agenticScanUUID,
		ProjectUUID: cfg.ProjectUUID,
		ScanUUID:    cfg.ScanUUID,
		Mode:        "swarm",
		AgentName:   cfg.AgentName,
		Protocol:    protocol,
		Model:       model,
		VulnType:    cfg.VulnType,
		ModuleNames: cfg.ModuleNames,
		SourcePath:  cfg.SourcePath,
		SourceType:  database.InferSourceType(cfg.SourcePath),
		SessionDir:  cfg.SessionDir,
		Status:      "running",
		StartedAt:   start,
	}
	if len(cfg.Inputs) > 0 {
		agenticScan.InputRaw = cfg.Inputs[0]
	}

	if s.repo != nil {
		// Upsert: when the API handler / CLI pre-inserted a row under our
		// agenticScanUUID, double-inserting would hit the unique constraint and log
		// a spurious warning. Probe first; update-with-OmitZero keeps any
		// caller-set fields (target_url, parent_run_uuid, …) intact. Every
		// update of the row is confined to the run's project, so a pinned UUID
		// that names another project's run never rewrites (or moves) it.
		if existing, _ := s.repo.GetAgenticScan(ctx, agenticScanUUID); existing != nil {
			if err := s.repo.UpdateAgenticScanInProject(ctx, agenticScan, agenticScan.ProjectUUID); err != nil {
				zap.L().Warn("Failed to seed existing agent run record", zap.Error(err))
			}
		} else {
			if err := s.repo.CreateAgenticScan(ctx, agenticScan); err != nil {
				zap.L().Warn("Failed to create agent run record", zap.Error(err))
			}
		}
	}

	result := &SwarmResult{AgenticScanUUID: agenticScanUUID}

	// The parent ctx may expire (--max-duration) or be cancelled by the
	// budget below; the run row is still finalized after that, so its writes
	// go through a context that outlives the run's.
	finalizeCtx := context.WithoutCancel(ctx)

	// Run budget: the engine charges every agent call; the first cap crossed
	// cancels the run with a *BudgetExhaustedError cause.
	budget := RunBudget{MaxCommands: cfg.MaxCommands, TokenBudget: cfg.TokenBudget, MaxCostUSD: cfg.MaxCostUSD, Model: model}
	if s.engine != nil && budget.Active() {
		var cancelBudget context.CancelCauseFunc
		ctx, cancelBudget = context.WithCancelCause(ctx)
		defer cancelBudget(nil)
		s.engine.SetRunBudget(budget, func(b *BudgetExhaustedError) {
			fmt.Fprintf(os.Stderr, "[swarm] %s — stopping\n", b.Reason)
			cancelBudget(b)
		})
	}

	// Fail fast on a broken olium provider so callers don't pay for
	// normalize + discovery before the very first LLM call dies on a
	// missing credential. Mirrors autopilot's RunAutonomous preflight.
	var err error
	if s.engine != nil && !cfg.SkipPreflight {
		if perr := s.engine.Preflight(ctx); perr != nil {
			err = fmt.Errorf("swarm preflight failed: %w", perr)
		}
	}

	// Execute phases (skipped on preflight failure)
	if err == nil {
		err = s.runSwarmPipeline(ctx, cfg, agenticScan, result)
	}

	// Finalize
	result.Duration = time.Since(start)
	now := time.Now()
	agenticScan.CompletedAt = now
	agenticScan.DurationMs = result.Duration.Milliseconds()
	agenticScan.FindingCount = result.TotalFindings

	// Pull cumulative token usage from the engine accumulator. Every
	// Engine.Run call during the pipeline (plan, source-analysis sub-agents,
	// triage, code-audit, repair) contributes here.
	if s.engine != nil {
		result.TokenUsage = s.engine.TokenUsage()
	}
	usage := claudecost.Usage{
		InputTokens:  int64(result.TokenUsage.InputTokens),
		OutputTokens: int64(result.TokenUsage.OutputTokens),
	}
	agenticScan.TotalInputTokens = usage.InputTokens
	agenticScan.TotalOutputTokens = usage.OutputTokens
	agenticScan.EstimatedCostUSD = usage.Price(agenticScan.Model)
	// Mirror the totals into the JSONB column so the existing per-phase
	// renderer in `vigolium agent session` surfaces them. Real per-phase
	// breakdown would require snapshotting the engine accumulator before
	// and after each pipeline phase — out of scope here; one rollup entry
	// is enough to keep operators from seeing an empty Token Usage block.
	if usage.InputTokens > 0 || usage.OutputTokens > 0 {
		agenticScan.TokenUsage = map[string]interface{}{
			"swarm": map[string]interface{}{
				"input_tokens":  usage.InputTokens,
				"output_tokens": usage.OutputTokens,
			},
		}
	}

	var budgetErr *BudgetExhaustedError
	if s.engine != nil {
		budgetErr = s.engine.BudgetExhausted()
	}
	if budgetErr != nil {
		result.BudgetStop = budgetErr.Stop
	}
	end := database.AgenticRunEnd{
		Err:             err,
		TimedOut:        err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded),
		BudgetExhausted: budgetErr != nil,
		Cancelled:       err != nil && budgetErr == nil && errors.Is(ctx.Err(), context.Canceled),
		Degraded:        result.Degraded,
	}
	result.TimedOut = end.TimedOut
	agenticScan.Status = database.AgenticRunStatus(end)
	switch {
	case budgetErr != nil:
		agenticScan.ErrorMessage = budgetErr.Reason
	case end.Cancelled && context.Cause(ctx) != nil:
		// Why it was cancelled (a signal, `agent cancel`), not a bare
		// "context canceled".
		agenticScan.ErrorMessage = context.Cause(ctx).Error()
	case err != nil:
		agenticScan.ErrorMessage = err.Error()
	case result.Degraded:
		agenticScan.ErrorMessage = strings.Join(result.Warnings, "\n")
	}

	if s.repo != nil {
		if updateErr := s.repo.UpdateAgenticScanInProject(finalizeCtx, agenticScan, agenticScan.ProjectUUID); updateErr != nil {
			zap.L().Warn("Failed to update agent run record", zap.Error(updateErr))
		}
	}

	if err != nil {
		return result, err
	}
	return result, nil
}

func (s *SwarmRunner) emitPhase(cfg SwarmConfig, phase string) {
	if cfg.PhaseCallback != nil {
		cfg.PhaseCallback(phase)
	}
	printPhaseLine(phase, fmt.Sprintf("phase started: %s", phase))
}

func (s *SwarmRunner) addWarning(result *SwarmResult, format string, args ...interface{}) {
	if result == nil {
		return
	}
	msg := fmt.Sprintf(format, args...)
	result.Degraded = true
	result.Warnings = append(result.Warnings, msg)
}

func (s *SwarmRunner) currentMaxFindingID(ctx context.Context, projectUUID string) int64 {
	if s.repo == nil || projectUUID == "" {
		return 0
	}
	var maxID int64
	if err := s.repo.DB().NewSelect().
		Model((*database.Finding)(nil)).
		ColumnExpr("COALESCE(MAX(id), 0)").
		Where("project_uuid = ?", projectUUID).
		Scan(ctx, &maxID); err != nil {
		zap.L().Debug("Failed to query max finding id", zap.Error(err))
		return 0
	}
	return maxID
}

func (s *SwarmRunner) writeSwarmCheckpoint(sessionDir string, projectUUID string, completedPhases []string, targetURL string, recordCount int, plan *SwarmPlan, extensionDir string, triageRound int, extensionRenames map[string]string, result *SwarmResult, stats swarmRecordStats) error {
	cp := &SwarmCheckpoint{
		CompletedPhases:  append([]string(nil), completedPhases...),
		TargetURL:        targetURL,
		RecordCount:      recordCount,
		Plan:             plan,
		ExtensionDir:     extensionDir,
		Timestamp:        time.Now(),
		TriageRound:      triageRound,
		ExtensionRenames: extensionRenames,
		InitialRecords:   stats.Initial,
		SourceRecords:    stats.Source,
		DiscoveryRecords: stats.Discovery,
	}
	if result != nil {
		cp.LastFindingID = s.currentMaxFindingID(context.Background(), projectUUID)
		cp.Warnings = append(cp.Warnings, result.Warnings...)
	}
	return writeCheckpoint(sessionDir, cp)
}

// phaseCompleted returns true if the given phase is in the checkpoint's completed list.
// It normalizes legacy phase names for backward compatibility with old checkpoints.
func phaseCompleted(cp *SwarmCheckpoint, phase string) bool {
	if cp == nil {
		return false
	}
	normalized := NormalizeSwarmPhase(phase)
	for _, p := range cp.CompletedPhases {
		if NormalizeSwarmPhase(p) == normalized {
			return true
		}
	}
	return false
}
