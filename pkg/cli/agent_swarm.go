package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	fileutil "github.com/projectdiscovery/utils/file"
	"github.com/spf13/cobra"
	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/internal/runner"
	"github.com/vigolium/vigolium/pkg/agent"
	"github.com/vigolium/vigolium/pkg/agent/agenttypes"
	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/notify/webhook"
	"github.com/vigolium/vigolium/pkg/spitolas"
	"github.com/vigolium/vigolium/pkg/storage"
	"github.com/vigolium/vigolium/pkg/terminal"
	"github.com/vigolium/vigolium/pkg/types"
	"go.uber.org/zap"
)

// agent swarm command flags
var (
	swarmTarget              string
	swarmInput               string
	swarmRecordUUIDs         []string
	swarmAllRecords          bool
	swarmRecordsFrom         string
	swarmSource              string
	swarmFiles               []string
	swarmVulnType            string
	swarmPrompt              string // --prompt: free-text task guidance (same slot as the positional [prompt])
	swarmPromptFile          string // --prompt-file: read task guidance from a file (same channel as --prompt)
	swarmFocus               string // internal: populated by the NL intent parser (no --focus flag)
	swarmSkills              []string
	swarmSkillTags           []string
	swarmNoSkillFilter       bool
	swarmModules             []string
	swarmMaxIterations       int
	swarmAgentLabel          string
	swarmDryRun              bool
	swarmShowPrompt          bool
	swarmSourceAnalysisOnly  bool
	swarmMaxDuration         time.Duration
	swarmMaxCommands         int
	swarmTokenBudget         int64
	swarmMaxCostUSD          float64
	swarmPreflight           agentPreflightFlags
	swarmProfile             string
	swarmOnlyPhase           string
	swarmSkipPhases          []string
	swarmStartFrom           string
	swarmInstruction         string // internal: populated by --plan-file and the NL intent parser (no --instruction flag)
	swarmPlanFile            string
	swarmPlanInputs          []string
	swarmDiscover            bool
	swarmBatchConcurrency    int
	swarmMaxMasterRetries    int
	swarmSubAgentConcurrency int
	swarmCodeAudit           bool
	swarmTriage              bool
	swarmForceExtensions     bool
	swarmMaxPlanRecords      int
	swarmMasterBatchSize     int
	swarmProbeConcurrency    int
	swarmProbeTimeout        time.Duration
	swarmMaxProbeBody        int
	swarmBrowserAuth         bool
	swarmAuthCookies         []string
	swarmAuthHeaders         []string
	swarmLoginCurl           string
	swarmAuthConfigPath      string
	swarmAuthFiles           []string
	swarmCredentials         string
	swarmCredentialSets      []agent.IntentCredentialSet
	swarmBrowserAuthRequired bool
	swarmRequiresBrowser     bool
	swarmBrowserStartURL     string
	swarmFocusRoutes         []string
	swarmAudit               string
	swarmPiolium             string
	swarmDiff                string
	swarmLastCommits         int
	swarmIntensity           string
	swarmUploadResults       bool
	swarmDisableGuardrail    bool
	swarmVerbose             bool
	swarmHeaded              bool

	// swarmOliumFlags carries the shared olium provider-override flags
	// (--provider/--model/--oauth-*/--gcp-*/--base-url), same as agent query and
	// triage. Registered/applied via the shared registerOliumOverrideFlags /
	// applyOliumOverrides helpers so swarm can't drift from the other commands.
	swarmOliumFlags oliumOverrides

	// swarmInstructionPrefix holds the verbatim task-guidance prompt when swarm
	// was invoked with a positional `<prompt>` argument or --prompt. See the
	// matching autopilotInstructionPrefix comment for the rationale.
	swarmInstructionPrefix string

	// swarmIntentApplied is set once the NL intent parser has populated the swarm
	// vars (applyIntentToSwarmFlags), so the explicit-path prompt auth-extraction
	// is skipped on the NL re-entry (runSwarmFromPrompt re-enters with cmd != nil,
	// unlike autopilot, so cmd alone can't distinguish the two paths). runAgentSwarm
	// consumes (resets) it so it never leaks into a later in-process invocation.
	swarmIntentApplied bool
)

var agentSwarmCmd = &cobra.Command{
	Use:   "swarm [prompt]",
	Short: "Agentic scan: AI-guided targeted vulnerability swarm",
	Long: `AI-guided vulnerability swarm: a master agent analyzes the target,
picks scanner modules, generates JS-extension payloads, scans, and triages.

Examples (natural-language prompt as positional arg):
  vigolium agent swarm "scan VAmPI source at ~/src/VAmPI on localhost:3005"
  vigolium agent swarm "Hunt SSRF on https://target/api — only credentialed /v2/billing paths"
  vigolium agent swarm --plan-file ginandjuice-plan.md

Task guidance comes from the positional [prompt] or --prompt (same slot). It is
forwarded verbatim to master + sub-agents (scope caveats, exploitation goals,
false-positive rules survive unedited) and parsed for target/source/focus.
--dry-run previews what the parser extracted.

Inputs (--input, auto-detected; also reads stdin when piped):
  URL · curl command · raw HTTP · Burp XML · base64 raw HTTP · record UUID

--plan-file: one file mixing prose + raw HTTP request(s) split on "---" or
fenced ` + "```http```" + ` blocks. Every request block becomes its own seed input.
Mutually exclusive with --input or a prompt (--prompt / positional).

Intensity presets (--intensity), explicit flags override:
  quick     — discovery + browser, no triage, 2h,  1 iteration
  balanced  — discovery + browser + triage (+code audit if --source), 12h  (default)
  deep      — discovery + browser + auth + triage, 24h, 5 iterations`,
	Args: cobra.MaximumNArgs(1),
	RunE: withInterruptContext(runAgentSwarm),
}

func init() {
	agentCmd.AddCommand(agentSwarmCmd)
	f := agentSwarmCmd.Flags()

	f.StringVarP(&swarmTarget, "target", "t", "", "Target URL (required when --source is used)")
	f.StringVar(&swarmInput, "input", "", "Raw input (curl command, raw HTTP, Burp XML, URL). Reads from stdin if piped")
	f.BoolVar(&globalDBIsolate, "db-isolate", false, dbIsolateAgentFlagUsage)
	f.StringSliceVar(&swarmRecordUUIDs, "record-uuid", nil, "HTTP record UUID or unique 8+ char prefix from the database (repeatable, or comma-separated)")
	f.BoolVar(&swarmAllRecords, "all-records", false, "Use every HTTP record in the active project as input")
	f.StringVar(&swarmRecordsFrom, "records-from", "", "Filter ingested HTTP records by spec (e.g. \"host=example.com,status=200,method=GET,path=/api,since=2026-04-01\")")
	f.StringVar(&swarmSource, "source", "", "Path to application source code for route discovery")
	f.StringSliceVar(&swarmFiles, "files", nil, "Specific source files to include (relative to --source)")
	f.StringVar(&swarmVulnType, "vuln-type", "", "Vulnerability type focus (e.g. sqli, xss, ssrf)")
	f.StringVar(&swarmPrompt, "prompt", "", "Free-text task guidance for the agent (same as the positional [prompt]; use --plan-file for a whole plan with seed HTTP requests)")
	f.StringVar(&swarmPromptFile, "prompt-file", "", "Read task guidance from a file (same channel as --prompt). Convenient for long/complex prompts; mutually exclusive with --prompt, the positional [prompt], and --plan-file")
	f.StringSliceVar(&swarmSkills, "skill", nil, "Force-load these skills by name into triage, bypassing planner selection (repeatable or comma-separated)")
	f.StringSliceVar(&swarmSkillTags, "skill-tag", nil, "Force-load every skill carrying one of these tags into triage (e.g. xss,idor)")
	f.BoolVar(&swarmNoSkillFilter, "no-skill-filter", false, "Load the full skill set into triage; ignore planner selection")
	f.StringSliceVarP(&swarmModules, "modules", "m", nil, "Explicit module names to include")
	f.IntVar(&swarmMaxIterations, "max-iterations", 3, "Maximum triage-rescan iterations")
	f.StringVar(&swarmAgentLabel, "agent-label", "", "Label recorded on the AgenticScan DB row; agent dispatch always uses olium")
	f.BoolVar(&swarmDryRun, "dry-run", false, "Render prompts without executing: no request to the target (no probe, discovery, recon or scan) and no provider call (a natural-language prompt is not parsed)")
	f.BoolVar(&swarmShowPrompt, "show-prompt", false, "Print rendered prompts to stderr before executing")
	f.BoolVar(&swarmSourceAnalysisOnly, "source-analysis-only", false, "Run only the source analysis phase and exit")
	f.DurationVar(&swarmMaxDuration, "max-duration", 12*time.Hour, "Maximum swarm duration (0 = unlimited; e.g. 6h, 24h)")
	f.StringVar(&swarmProfile, "profile", "", "Scanning profile to use")
	f.StringVar(&swarmOnlyPhase, "only", "", "Run only this scanning phase (discovery, spidering, spa, dynamic-assessment, external-harvest)")
	f.StringSliceVar(&swarmSkipPhases, "skip", nil, "Skip specific phases (recon, discovery, spidering, spa, dynamic-assessment, external-harvest, triage, rescan)")
	f.StringVar(&swarmStartFrom, "start-from", "", "Resume from a specific phase (native-normalize, source-analysis, code-audit, native-discover, native-recon, plan, native-extension, native-scan, triage)")
	f.StringVar(&swarmPlanFile, "plan-file", "", "Path to a plan file mixing free-text guidance and raw HTTP request(s). Every request block becomes a seed input; cannot be combined with --input or a prompt (--prompt / positional)")
	f.BoolVar(&swarmDiscover, "discover", false, "Run discovery+spidering before master agent planning to expand attack surface")
	f.BoolVar(&swarmCodeAudit, "code-audit", false, "Enable AI security code audit phase (on by default when --source is provided, use --code-audit=false to disable)")
	// Hidden alias for pipeline backward compatibility
	f.IntVar(&swarmMaxIterations, "max-rescan-rounds", 3, "Alias for --max-iterations (pipeline backward compatibility)")
	_ = agentSwarmCmd.Flags().MarkHidden("max-rescan-rounds")

	f.IntVar(&swarmBatchConcurrency, "batch-concurrency", 0, "Max parallel master agent batches (0 = auto, scales with CPU count)")
	f.IntVar(&swarmMaxMasterRetries, "max-master-retries", 3, "Max master agent retries on parse failure")
	f.IntVar(&swarmSubAgentConcurrency, "sub-agent-concurrency", 3, "Max parallel source analysis sub-agents (routes, auth, extensions)")
	f.IntVar(&swarmMaxPlanRecords, "max-plan-records", 25, "Max records sent to plan agent (selects most interesting with one slot per URL prefix; 0 = no limit). Defaults are overridden by --intensity: quick=10, balanced=25, deep=50.")
	f.IntVar(&swarmMasterBatchSize, "master-batch-size", 0, "Max records per master agent batch (0 = default 5)")
	f.IntVar(&swarmProbeConcurrency, "probe-concurrency", 0, "Max parallel probe requests (0 = default 10)")
	f.DurationVar(&swarmProbeTimeout, "probe-timeout", 0, "Per-request probe timeout (0 = default 10s)")
	f.IntVar(&swarmMaxProbeBody, "max-probe-body", 0, "Max response body size in bytes during probing (0 = default 2MB)")
	f.BoolVar(&swarmTriage, "triage", false, "Enable AI triage and rescan phases. Intensity preset overrides this: balanced/deep enable triage by default; quick disables it. Use --triage=false to force-disable on balanced/deep.")
	f.BoolVar(&swarmForceExtensions, "with-extensions", false, "Force the extension agent to run even when the planner decides built-in modules are sufficient (no effect with --dry-run)")

	// Browser automation. The browser is always available (agent.browser.enable
	// defaults to true), so there is no --browser flag; credentials for the auth
	// phase are taken from the prompt (e.g. swarm "log in as admin/admin123 ...").
	f.BoolVar(&swarmHeaded, "headed", false, "Show the browser window during the run (native --discover spidering, in-process probes, and agent-browser subprocesses); sets VIGOLIUM_BROWSER_HEADED=1 for the run. Debugging aid.")
	_ = f.MarkHidden("headed")
	f.BoolVar(&swarmBrowserAuth, "browser-auth", false, "Run the browser-based auth phase before discovery")

	// Direct auth injection — bypass the browser when you already have a session.
	f.StringArrayVar(&swarmAuthCookies, "cookie", nil, "Session cookie name=value pair (repeatable; e.g. --cookie 'session=abc123'). Injected into recon, discovery, and scan as Cookie: header. Commas are literal.")
	f.StringArrayVarP(&swarmAuthHeaders, "header", "H", nil, "Inject HTTP header into recon, discovery, and scan (repeatable; e.g. -H 'Authorization: Bearer xxx'). Commas are literal.")
	f.StringVar(&swarmLoginCurl, "login-curl", "", "Curl command for login flow; replayed by the auth runtime to capture a fresh session. Cookies/headers from a successful response are reused for the scan.")
	f.StringVar(&swarmAuthConfigPath, "auth-config", "", "Path to an existing agent-format auth-config.yaml (a native session file is detected and loaded as --auth-file). Skips both browser auth and --cookie/--header/--login-curl synthesis. Mutually exclusive with --auth-file.")
	f.StringArrayVar(&swarmAuthFiles, "auth-file", nil, authFileFlagUsage+" Skips both browser auth and --cookie/--header/--login-curl synthesis. Mutually exclusive with --auth-config.")
	addFlagAliases(agentSwarmCmd, authFileAliases)

	// Nested audit harness: off unless asked for. Each one launches a separate
	// coding-agent CLI (vigolium-audit drives claude/codex, piolium drives pi).
	f.StringVar(&swarmAudit, "audit", "off", "Nested vigolium-audit harness run alongside the swarm (launches a claude/codex CLI; needs --source): lite (3-phase, bare --audit), balanced (9-phase), deep (12-phase), or off. Default off: the intensity preset never turns it on")
	agentSwarmCmd.Flag("audit").NoOptDefVal = "lite" // bare --audit defaults to lite
	f.StringVar(&swarmPiolium, "piolium", "", "Nested piolium audit harness (Pi runtime; launches a pi CLI; needs --source): lite, balanced, deep, longshot, etc. Default empty = off; an installed pi is never picked automatically")
	agentSwarmCmd.Flag("piolium").NoOptDefVal = "lite"

	// Diff context
	f.StringVar(&swarmDiff, "diff", "", "Focus on changed code: PR URL (github.com/.../pull/123), git ref range (main...branch), or HEAD~N")
	f.IntVar(&swarmLastCommits, "last-commits", 0, "Focus on last N commits (shorthand for --diff HEAD~N)")

	// Intensity
	f.StringVar(&swarmIntensity, "intensity", "balanced", "Scan intensity preset: quick, balanced, or deep")

	// Olium provider overrides (shared with agent query/triage)
	registerOliumOverrideFlags(agentSwarmCmd, &swarmOliumFlags)

	f.BoolVar(&swarmUploadResults, "upload-results", false, "Upload scan results to cloud storage after completion (requires storage config)")
	f.BoolVar(&swarmDisableGuardrail, "disable-guardrail", false, "Skip the prompt-safety classifier on the natural-language prompt (use only when refusing a known-good prompt)")
	f.BoolVarP(&swarmVerbose, "verbose", "v", false, "Show a per-tool head/tail preview of each tool result alongside the standard one-liner")

	// Run budgets, charged after every agent call of the run. Hitting one
	// stops the swarm: status budget_exhausted, exit 5.
	f.IntVar(&swarmMaxCommands, "max-commands", 0, "Tool-call budget across every agent call of the run (0 = no cap). Hitting it stops the run: status budget_exhausted, exit 5")
	f.Int64Var(&swarmTokenBudget, "token-budget", 0, "Cap on the run's cumulative input+output tokens across every agent call (0 = no cap). Hitting it stops the run: status budget_exhausted, exit 5")
	f.Float64Var(&swarmMaxCostUSD, "max-cost-usd", 0, "Cap on the run's estimated spend in USD across every agent call (0 = no cap). Hitting it stops the run: status budget_exhausted, exit 5")
	registerAgentPreflightFlags(agentSwarmCmd, &swarmPreflight)
}

func runAgentSwarm(cmd *cobra.Command, args []string) (err error) {
	// The bash tool's children run against this process's binary, database,
	// project and config (agent_child_env.go).
	installAgentChildEnv()
	defer syncLogger()
	defer closeDatabaseOnExit()

	// Natural-language prompt handling. The task guidance comes from either the
	// positional [prompt] or --prompt (same slot). With no explicit structured
	// flags, it drives the run through the LLM intent parser. With
	// structured flags present, the prompt is preserved verbatim as instruction
	// context rather than silently discarded; explicit flags still win for
	// structured fields.
	rawPrompt, err := resolveRawPrompt(args, swarmPrompt, swarmPromptFile, swarmPlanFile)
	if err != nil {
		return err
	}
	hasExplicitFlags := swarmTarget != "" || swarmInput != "" || len(swarmRecordUUIDs) > 0 || swarmAllRecords || swarmRecordsFrom != "" || swarmSource != "" || swarmPlanFile != ""
	if rawPrompt != "" && !hasExplicitFlags {
		return runSwarmFromPrompt(cmd, rawPrompt)
	}
	if rawPrompt != "" {
		swarmInstructionPrefix = rawPrompt
	}

	// Resolve --plan-file into an instruction + seed inputs before the input
	// guards run. Swarm is multi-seed: every request block in the plan file
	// becomes an independent seed input (appended in buildSwarmInputs).
	if swarmPlanFile != "" {
		planInstruction, planRequests, perr := resolvePlanFile(swarmPlanFile, swarmInput)
		if perr != nil {
			return perr
		}
		swarmInstruction = planInstruction
		swarmPlanInputs = planRequests
	}

	// Validate: at least one input source (stdin is checked later in buildSwarmInputs)
	if swarmTarget == "" && swarmInput == "" && len(swarmRecordUUIDs) == 0 && !swarmAllRecords && swarmRecordsFrom == "" && swarmSource == "" && len(swarmPlanInputs) == 0 && !fileutil.HasStdin() {
		return usageErrorf("at least one input is required: --target, --input, --record-uuid, --all-records, --records-from, --source, --plan-file, or pipe via stdin\n\nOr use a natural language prompt:\n  vigolium agent swarm \"scan source at ~/src/app on localhost:3005\"")
	}

	// Source-only mode: --source without any target/input is allowed but skips dynamic testing
	sourceOnly := swarmSource != "" && swarmTarget == "" && swarmInput == "" && len(swarmRecordUUIDs) == 0 && !swarmAllRecords && swarmRecordsFrom == "" && len(swarmPlanInputs) == 0 && !fileutil.HasStdin()
	if sourceOnly {
		fmt.Fprintf(os.Stderr, "%s No --target specified. Dynamic testing (discovery, scanning, triage) will be skipped.\n",
			terminal.WarningSymbol())
		fmt.Fprintf(os.Stderr, "%s Running source-only analysis: source analysis → code audit\n",
			terminal.WarningSymbol())
		if cmd.Flags().Changed("discover") {
			fmt.Fprintf(os.Stderr, "%s --discover ignored without a target URL\n",
				terminal.WarningSymbol())
		}
	}

	// --source-analysis-only requires --source
	if swarmSourceAnalysisOnly && swarmSource == "" {
		return usageErrorf("--source-analysis-only requires --source")
	}
	if len(swarmAuthFiles) > 0 && swarmAuthConfigPath != "" {
		return usageErrorf("--auth-file and --auth-config are mutually exclusive (--auth-file takes native session files, --auth-config an agent auth-config)")
	}

	// Resolve intensity preset — apply before other flag processing
	intensity, intensityErr := agent.ValidateIntensity(swarmIntensity)
	if intensityErr != nil {
		return intensityErr
	}
	{
		changed := map[string]bool{
			"discover":       cmd.Flags().Changed("discover"),
			"code-audit":     cmd.Flags().Changed("code-audit"),
			"triage":         cmd.Flags().Changed("triage"),
			"max-iterations": cmd.Flags().Changed("max-iterations"),
			// The preset's audit mode is never applied: a nested agent CLI
			// runs only when --audit/--piolium (or the prompt) asks for one.
			"audit":             true,
			"max-plan-records":  cmd.Flags().Changed("max-plan-records"),
			"master-batch-size": cmd.Flags().Changed("master-batch-size"),
			"batch-concurrency": cmd.Flags().Changed("batch-concurrency"),
			"probe-concurrency": cmd.Flags().Changed("probe-concurrency"),
			"browser-auth":      cmd.Flags().Changed("browser-auth"),
			"swarm-duration":    cmd.Flags().Changed("max-duration"),
		}
		intensityResult := agent.ResolveSwarmIntensity(intensity, agent.SwarmIntensityPreset{
			Discover:         swarmDiscover,
			CodeAudit:        swarmCodeAudit,
			Triage:           swarmTriage,
			MaxIterations:    swarmMaxIterations,
			Audit:            swarmAudit,
			MaxPlanRecords:   swarmMaxPlanRecords,
			MasterBatchSize:  swarmMasterBatchSize,
			BatchConcurrency: swarmBatchConcurrency,
			ProbeConcurrency: swarmProbeConcurrency,
			// Browser is not overridable from the CLI (always on), so it is
			// omitted — the preset's Browser:true wins and the result is unused.
			Auth:          swarmBrowserAuth,
			SwarmDuration: swarmMaxDuration,
		}, changed)
		swarmDiscover = intensityResult.Discover
		swarmCodeAudit = intensityResult.CodeAudit
		swarmTriage = intensityResult.Triage
		swarmMaxIterations = intensityResult.MaxIterations
		swarmAudit = intensityResult.Audit
		swarmMaxPlanRecords = intensityResult.MaxPlanRecords
		swarmMasterBatchSize = intensityResult.MasterBatchSize
		swarmBatchConcurrency = intensityResult.BatchConcurrency
		swarmProbeConcurrency = intensityResult.ProbeConcurrency
		swarmBrowserAuth = intensityResult.Auth
		swarmMaxDuration = intensityResult.SwarmDuration
	}

	// Enable code-audit by default when --source is provided (unless intensity already set it)
	if swarmSource != "" && !cmd.Flags().Changed("code-audit") && !cmd.Flags().Changed("intensity") {
		swarmCodeAudit = true
	}

	// Global → project overlay; --scanning-profile is layered on below.
	settings, err := loadProjectSettings(globalConfig)
	if err != nil {
		return err
	}
	// Layer the global --ext / --ext-dir flags onto settings so user-supplied
	// extensions ride alongside any agent-generated ones in the swarm pipeline.
	applyGlobalExtFlagsToSettings(settings)

	// Apply the shared olium provider overrides onto settings (the swarm pipeline
	// reads settings.Agent.Olium directly), same as agent query/triage.
	applyOliumOverrides(settings, &swarmOliumFlags)
	swarmPreflight.apply(settings)
	if err := validateAgentBudgets(swarmMaxCommands, swarmTokenBudget, swarmMaxCostUSD); err != nil {
		return err
	}

	forceSwarmBrowserOn(settings)

	if swarmHeaded {
		_ = os.Setenv(spitolas.EnvBrowserHeaded, "1")
	}

	// Override SQLite path if --db flag is set
	clicommon.ApplyDBPathPin(&settings.Database, globalDB)

	// Apply scanning profile
	if swarmProfile != "" {
		profilePath := settings.ScanningStrategy.ResolveProfilePath(swarmProfile)
		profile, profileErr := config.LoadProfile(profilePath)
		if profileErr != nil {
			return fmt.Errorf("failed to load scanning profile %q: %w", swarmProfile, profileErr)
		}
		if err := config.ApplyProfile(settings, profile); err != nil {
			return fmt.Errorf("failed to apply scanning profile %q: %w", swarmProfile, err)
		}
	}

	// Under --db-isolate the run's store is about to become a fresh scratch
	// file, which holds none of the destination's earlier runs: a pinned
	// --scan-uuid is checked against the destination first, then against the
	// working store below like any run's.
	if globalDBIsolate && globalScanUUID != "" {
		if err := claimPinnedAgentRunInIsolateDest(cmdContext(cmd), settings, globalScanUUID, "swarm", swarmStartFrom != ""); err != nil {
			return err
		}
	}

	// --db-isolate: scan into a private temp DB and merge into the real --db
	// (or default DB) at the end, so parallel swarm runs can share one --db
	// without contending on a single SQLite writer. Registered before the DB
	// opens so the merge defer runs after db.Close() (LIFO).
	finish, dErr := dbIsolateBegin(settings, globalSilent)
	if dErr != nil {
		return dErr
	}
	defer func() { err = finish(err) }()

	// Open DB
	db, err := database.NewDB(&settings.Database)
	if err != nil {
		return fmt.Errorf("failed to create database: %w", err)
	}
	defer func() { _ = db.Close() }()

	ctx := cmdContext(cmd)
	if err := db.EnsureSchemaReady(ctx); err != nil {
		return fmt.Errorf("failed to create schema: %w", err)
	}
	repo := database.NewRepository(db)

	// Create agent engine (olium-backed, in-process).
	engine := agent.NewEngine(settings, repo)

	// Resolve project UUID
	projectUUID, err := resolveProjectUUID()
	if err != nil {
		return err
	}

	// A pinned UUID that names another project's run, a run of another mode,
	// or a finished run is refused before its session directory or row can be
	// touched. --start-from re-enters a run, so a finished swarm of this
	// project is allowed back in then.
	if globalScanUUID != "" {
		if err := claimPinnedAgentRunResuming(ctx, repo, globalScanUUID, projectUUID, "swarm", swarmStartFrom != ""); err != nil {
			return err
		}
	}

	// swarmInstruction is populated only by --plan-file (above); the raw prompt
	// (--prompt / positional) is layered in front as the verbatim prefix.
	instruction := prependVerbatimPrompt(swarmInstruction, swarmInstructionPrefix)

	// Explicit-flag path: the prompt was passed verbatim (never parsed), so pull
	// any credentials / auth intent out of it here. Skipped when the NL intent
	// parser already populated the auth vars, and under --dry-run so a preview
	// never makes a live LLM call. Consume the flag (reset it) so it can't leak
	// into a later in-process run — it's a per-invocation signal, not global state.
	nlApplied := swarmIntentApplied
	swarmIntentApplied = false
	if !nlApplied && !swarmDryRun {
		extractPromptAuthIntentSwarm(settings, repo, swarmInstructionPrefix)
	}

	// Build inputs list (resolves --all-records / --records-from against the DB)
	inputs, err := buildSwarmInputs(ctx, repo, projectUUID)
	if err != nil {
		return err
	}

	// Derive swarmTarget from the first input when -t/--target wasn't supplied.
	// The discovery callback below closes over swarmTarget, so an empty value
	// here turns into opts.Targets = []string{""} and wastes a spider pass on
	// an empty host before the DB-derived target rescues the run.
	if swarmTarget == "" && len(inputs) > 0 {
		if derived, derr := agent.TargetURLFromInput(ctx, inputs[0], "", repo); derr == nil && derived != "" {
			swarmTarget = derived
		}
	}

	// Create session directory upfront so callbacks can write to it.
	// --scan-uuid pins the run for cross-node sync; otherwise mint fresh.
	swarmAgenticScanUUID := pinnedOrNewUUID(globalScanUUID)
	// Resolve a concrete, run-unique native scan_uuid. When --scan-uuid is
	// pinned we honor it (cross-node sync); otherwise mint a fresh one so the
	// native scan's findings are tagged with a UUID this run owns. The pipeline
	// later stamps agentic_scan_uuid onto those findings and scopes all
	// finding counts to the run instead of the whole project.
	swarmScanUUID := pinnedOrNewUUID(globalScanUUID)
	sessionDir, sdErr := agent.EnsureSessionDir(settings.Agent.EffectiveSessionsDir(), swarmAgenticScanUUID)
	if sdErr != nil {
		zap.L().Warn("Failed to create session dir", zap.Error(sdErr))
	}

	if storage.IsGCSURI(swarmSource) {
		extractedPath, cleanup, gcsErr := storage.ResolveGCSSource(&settings.Storage, swarmSource, projectUUID)
		if gcsErr != nil {
			return fmt.Errorf("failed to resolve gs:// source: %w", gcsErr)
		}
		defer cleanup()
		swarmSource = extractedPath
	}

	// Resolve source (git URL, archive, local path) and diff context
	var swarmDiffCtx *agenttypes.DiffContext
	if swarmSource != "" || swarmDiff != "" || swarmLastCommits > 0 {
		var err error
		swarmSource, swarmFiles, swarmDiffCtx, err = agent.ResolveSourceAndDiff(
			swarmSource, swarmDiff, swarmLastCommits, swarmFiles, sessionDir)
		if err != nil {
			return err
		}
	}

	// Track generated auth config path (set by SourceAnalysisCallback, used by scan callbacks)
	var generatedAuthConfig string
	var reconExtraHeaders map[string]string

	// Inline auth injection (--auth-file / --auth-config / --cookie / --header /
	// --login-curl). Resolved before any phase so recon, discovery, and scan
	// all see the session. --auth-file (native, validated like scan's) and
	// --auth-config are used as given (resolveSwarmAuth); otherwise we
	// synthesize an AgentSessionConfig from the inline flags.
	authSrc, authErr := resolveSwarmAuth(settings, swarmAuthFiles, swarmAuthConfigPath, sessionDir)
	if authErr != nil {
		return authErr
	}
	switch {
	case authSrc != nil:
		generatedAuthConfig = authSrc.Path
		reconExtraHeaders = agent.ExtraHeadersFromAuth(authSrc.Config)
		if swarmBrowserAuth {
			zap.L().Info("Disabling --browser-auth because --auth-file/--auth-config was provided")
			swarmBrowserAuth = false
		}
	case len(swarmAuthCookies) > 0 || len(swarmAuthHeaders) > 0 || swarmLoginCurl != "":
		cfg, synthErr := agent.SynthesizeAuthConfig(swarmAuthCookies, swarmAuthHeaders, swarmLoginCurl)
		if synthErr != nil {
			return fmt.Errorf("synthesize auth config: %w", synthErr)
		}
		if cfg != nil {
			authPath, writeErr := agent.WriteAuthConfigYAML(sessionDir, cfg)
			if writeErr != nil {
				return fmt.Errorf("write synthesized auth-config.yaml: %w", writeErr)
			}
			generatedAuthConfig = authPath
			reconExtraHeaders = agent.ExtraHeadersFromAuth(cfg)
			zap.L().Info("Synthesized auth-config from CLI flags",
				zap.String("path", authPath),
				zap.Int("cookies", len(swarmAuthCookies)),
				zap.Int("headers", len(swarmAuthHeaders)),
				zap.Bool("login_curl", swarmLoginCurl != ""))
			// When the operator pre-supplies auth, skip the browser auth
			// phase — running it would clobber the session they just gave us.
			if swarmBrowserAuth {
				zap.L().Info("Disabling --browser-auth because inline auth flags were provided")
				swarmBrowserAuth = false
			}
		}
	}

	// The intent-parsed focus is a fallback for --vuln-type
	if swarmFocus != "" && swarmVulnType == "" {
		swarmVulnType = swarmFocus
	}

	// Normalize phase names to support legacy aliases (e.g., "normalize" → "native-normalize")
	swarmStartFrom = agent.NormalizeSwarmPhase(swarmStartFrom)
	for i, p := range swarmSkipPhases {
		swarmSkipPhases[i] = agent.NormalizeSwarmPhase(p)
	}

	// Append SwarmPhaseTriage to the skip list when triage is off after
	// intensity resolution. quick → off, balanced/deep → on (preset
	// default); the user can flip either side with --triage / --triage=false.
	if !swarmTriage && !agent.PhaseSkipped(swarmSkipPhases, agent.SwarmPhaseTriage) {
		swarmSkipPhases = append(swarmSkipPhases, agent.SwarmPhaseTriage)
	}

	// Build swarm config
	cfg := agent.SwarmConfig{
		Inputs:             inputs,
		Instruction:        instruction,
		SourcePath:         swarmSource,
		Files:              swarmFiles,
		DiffContext:        swarmDiffCtx,
		VulnType:           swarmVulnType,
		Focus:              swarmFocus,
		SkillNames:         swarmSkills,
		SkillTags:          swarmSkillTags,
		NoSkillFilter:      swarmNoSkillFilter,
		ModuleNames:        swarmModules,
		OnlyPhase:          swarmOnlyPhase,
		SkipPhases:         swarmSkipPhases,
		MaxIterations:      swarmMaxIterations,
		BatchConcurrency:   swarmBatchConcurrency,
		MaxMasterRetries:   swarmMaxMasterRetries,
		SAMaxConcurrency:   swarmSubAgentConcurrency,
		MaxPlanRecords:     swarmMaxPlanRecords,
		AgentName:          swarmAgentLabel,
		DryRun:             swarmDryRun,
		ShowPrompt:         swarmShowPrompt,
		SourceAnalysisOnly: swarmSourceAnalysisOnly,
		CodeAudit:          swarmCodeAudit,
		ForceExtensions:    swarmForceExtensions,
		Browser:            settings.Agent.Browser.IsEnabled(),
		Auth:               swarmBrowserAuth,
		Credentials:        swarmCredentials,
		CredentialSets:     append([]agent.IntentCredentialSet(nil), swarmCredentialSets...),
		AuthRequired:       swarmBrowserAuthRequired,
		RequiresBrowser:    swarmRequiresBrowser,
		BrowserStartURL:    swarmBrowserStartURL,
		FocusRoutes:        append([]string(nil), swarmFocusRoutes...),
		SessionsDir:        settings.Agent.EffectiveSessionsDir(),
		SessionDir:         sessionDir,
		AgenticScanUUID:    swarmAgenticScanUUID,
		ProjectUUID:        projectUUID,
		ScanUUID:           swarmScanUUID,
		MasterBatchSize:    swarmMasterBatchSize,
		ProbeConcurrency:   swarmProbeConcurrency,
		ProbeTimeout:       swarmProbeTimeout,
		MaxProbeBodySize:   swarmMaxProbeBody,
		ReconExtraHeaders:  reconExtraHeaders,
		MaxCommands:        swarmMaxCommands,
		TokenBudget:        swarmTokenBudget,
		MaxCostUSD:         swarmMaxCostUSD,
		SkipPreflight:      swarmPreflight.skip || swarmDryRun,
	}
	if !swarmDryRun {
		if err := agent.ProviderDialCheck(ctx, &settings.Agent.Olium); err != nil {
			return err
		}
	}

	// Wire the nested audit harness: only an explicit --audit/--piolium (or a
	// prompt that asks for one) launches it.
	auditCfg, auditHarness, auditHarnessDoc := resolveSwarmAuditHarness(swarmAudit, swarmPiolium, swarmSource, settings.Agent.Audit)
	if auditCfg != nil {
		cfg.Audit = auditCfg
		cfg.AuditHarness = auditHarness
	}

	// --start-from: build a synthetic checkpoint with all prior phases marked completed
	if swarmStartFrom != "" {
		syntheticCP, scErr := buildSyntheticCheckpoint(swarmStartFrom)
		if scErr != nil {
			return scErr
		}
		if syntheticCP != nil {
			_ = agent.WriteCheckpointToDir(sessionDir, syntheticCP)
			cfg.ResumeDir = sessionDir
		}
	}

	// Only stream raw agent output in verbose/debug mode.
	// In normal mode, phase progress lines (❯ phase │ ...) and output file
	// paths are printed instead — the full LLM response is saved to the
	// session directory.
	if settings.Agent.StreamEnabled() && zap.L().Core().Enabled(zap.DebugLevel) {
		// agentStreamSink() sends the raw stream to stderr under --json so the
		// machine-readable summary on stdout stays clean.
		cfg.StreamWriter = agentStreamSink()
	}
	cfg.Verbose = swarmVerbose
	// Always persist the stream to {sessionDir}/runtime.log — even in
	// non-verbose mode — so `vigolium log <uuid>` can replay it later.
	if tee, closer := teeToRuntimeLog(cfg.StreamWriter, sessionDir); closer != nil {
		cfg.StreamWriter = tee
		defer func() { _ = closer.Close() }()
	}

	// Wire source analysis callback to process session config into auth-config.yaml
	cfg.SourceAnalysisCallback = func(saResult *agent.SourceAnalysisResult) error {
		if saResult.SessionConfig != nil && len(saResult.SessionConfig.Sessions) > 0 {
			authPath, writeErr := agent.WriteAuthConfigYAML(sessionDir, saResult.SessionConfig)
			if writeErr != nil {
				return writeErr
			}
			generatedAuthConfig = authPath
			zap.L().Info("Generated auth config written",
				zap.String("path", authPath),
				zap.Int("sessions", len(saResult.SessionConfig.Sessions)))
		}
		return nil
	}

	// Plumb browser-auth output into the same generatedAuthConfig slot so
	// the discovery + scan funcs see the captured session. Without this,
	// the auth phase's auth-config.yaml sits on disk unused.
	cfg.BrowserAuthCallback = newBrowserAuthCallback(&generatedAuthConfig, "")

	// Wire scan callback with auth config support
	phaseCfg := swarmNativePhaseConfig{
		Target:      swarmTarget,
		ProjectUUID: projectUUID,
		ScanUUID:    swarmScanUUID,
		ConfigPath:  globalConfig,
		Verbose:     globalVerbose,
	}

	cfg.ScanFunc = buildAgentSwarmScanFunc(settings, repo, phaseCfg, swarmOnlyPhase, swarmSkipPhases, &generatedAuthConfig)

	// Wire optional discovery callback
	if swarmDiscover {
		cfg.DiscoverFunc = buildSwarmDiscoverFunc(settings, repo, phaseCfg, &generatedAuthConfig)
	}

	// Set up timeout
	if swarmMaxDuration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, swarmMaxDuration)
		defer cancel()
	}
	var stopCancelWatch func()
	ctx, stopCancelWatch = watchAgentCancel(ctx, repo, sessionDir, swarmAgenticScanUUID)
	defer stopCancelWatch()

	// Resolve effective agent name for display
	effectiveAgent := cfg.AgentName
	if effectiveAgent == "" {
		effectiveAgent = settings.Agent.DefaultAgent
	}

	// Print agent configuration banner (styled like Scan Configuration)
	inputDesc := swarmTarget
	if inputDesc == "" && swarmInput != "" {
		inputDesc = truncateSwarmInput(swarmInput, 80)
	}
	if inputDesc == "" && len(swarmRecordUUIDs) > 0 {
		if len(swarmRecordUUIDs) == 1 {
			inputDesc = "record:" + swarmRecordUUIDs[0]
		} else {
			inputDesc = fmt.Sprintf("records:%d", len(swarmRecordUUIDs))
		}
	}

	fmt.Fprintf(os.Stderr, "%s %s\n", terminal.Green(terminal.SymbolStart), terminal.BoldHiBlue("Agent Configuration"))

	// Mode + Agent + Model on one line
	mode := "swarm"
	if swarmSourceAnalysisOnly {
		mode = "swarm (source-analysis-only)"
	}
	// Resolve model from the olium config for banner display.
	effectiveModel := settings.Agent.Olium.Model
	modeLine := fmt.Sprintf("  %s Mode: %s | Agent: %s",
		terminal.Purple(terminal.SymbolInfo),
		terminal.HiTeal(mode),
		terminal.HiTeal(effectiveAgent))
	if effectiveModel != "" {
		modeLine += fmt.Sprintf(" | Model: %s", terminal.HiTeal(effectiveModel))
	}
	fmt.Fprintln(os.Stderr, modeLine)

	// Intensity
	fmt.Fprintf(os.Stderr, "  %s Intensity: %s\n", terminal.Purple(terminal.SymbolInfo), terminal.HiTeal(swarmIntensity))

	// Prompt
	promptPath := agent.ResolveTemplatePath(agent.SwarmPromptPlan, settings.Agent.TemplatesDir)
	fmt.Fprintf(os.Stderr, "  %s Prompt: %s %s\n", terminal.Purple(terminal.SymbolInfo),
		terminal.Orange(agent.SwarmPromptPlan), terminal.Muted(promptPath))

	// Target / Inputs
	if inputDesc != "" {
		fmt.Fprintf(os.Stderr, "  %s Target: %s\n", terminal.Purple(terminal.SymbolTarget), terminal.Orange(inputDesc))
	}

	// Source
	if swarmSource != "" {
		fmt.Fprintf(os.Stderr, "  %s Source: %s\n", terminal.Purple(terminal.SymbolInfo), terminal.HiTeal(terminal.ShortenHome(swarmSource)))
	}

	// Diff
	if swarmDiffCtx != nil {
		fmt.Fprintf(os.Stderr, "  %s Diff: %s (%d changed files)\n",
			terminal.Purple(terminal.SymbolInfo),
			terminal.HiTeal(swarmDiffCtx.DiffRef),
			len(swarmDiffCtx.ChangedFiles))
	}

	// Phases — show enabled/disabled status for each swarm phase
	swarmPhaseLabel := func(name string, enabled bool) string {
		if !enabled {
			return terminal.Gray(terminal.SymbolError) + " " + terminal.Gray(name)
		}
		return terminal.Green(terminal.SymbolSuccess) + " " + terminal.HiCyan(name)
	}
	hasSource := swarmSource != ""
	isSkipped := func(phase string) bool {
		for _, s := range swarmSkipPhases {
			if strings.EqualFold(s, phase) {
				return true
			}
		}
		return false
	}
	sourceAnalysisOnly := swarmSourceAnalysisOnly

	fmt.Fprintf(os.Stderr, "  %s Phases: %s | %s | %s | %s\n",
		terminal.Purple(terminal.SymbolInfo),
		swarmPhaseLabel("SourceAnalysis", hasSource),
		swarmPhaseLabel("CodeAudit", swarmCodeAudit && hasSource),
		swarmPhaseLabel("Discovery", swarmDiscover && !isSkipped("discovery")),
		swarmPhaseLabel("Plan", !sourceAnalysisOnly))
	fmt.Fprintf(os.Stderr, "           %s | %s | %s\n",
		swarmPhaseLabel("Scan", !sourceAnalysisOnly),
		swarmPhaseLabel("Triage", !sourceAnalysisOnly && !isSkipped("triage")),
		swarmPhaseLabel("Rescan", !sourceAnalysisOnly && !isSkipped("rescan")))

	// Vulnerability focus / focus area
	if swarmVulnType != "" {
		fmt.Fprintf(os.Stderr, "  %s Vuln focus: %s\n", terminal.Purple(terminal.SymbolInfo), terminal.Orange(swarmVulnType))
	} else if swarmFocus != "" {
		fmt.Fprintf(os.Stderr, "  %s Focus area: %s\n", terminal.Purple(terminal.SymbolInfo), terminal.Orange(swarmFocus))
	}

	// Iteration limits
	durationStr := "unlimited"
	if swarmMaxDuration > 0 {
		durationStr = swarmMaxDuration.String()
	}
	fmt.Fprintf(os.Stderr, "  %s Limits: max-iterations=%s | duration=%s\n",
		terminal.Purple(terminal.SymbolInfo),
		terminal.HiBlue(fmt.Sprintf("%d", swarmMaxIterations)),
		terminal.HiBlue(durationStr))

	// Session dir
	if sessionDir != "" {
		fmt.Fprintf(os.Stderr, "  %s Session: %s\n", terminal.Purple(terminal.SymbolInfo),
			terminal.Muted(terminal.ShortenHome(sessionDir)))
	}

	// Tips
	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "  %s %s %s %s\n",
		terminal.TipPrefix(), terminal.Gray("Use"), terminal.Cyan("--prompt \"focus on ...\""), terminal.Gray("to tell the agent to focus on a specific area (e.g. auth bypass, IDOR, SQLi)"))
	fmt.Fprintf(os.Stderr, "  %s %s %s %s\n",
		terminal.TipPrefix(), terminal.Gray("Use"), terminal.Cyan("--discover"), terminal.Gray("to run discovery+spidering before planning to expand the attack surface"))
	fmt.Fprintln(os.Stderr)

	// Wire phase callback for verbose output
	cfg.PhaseCallback = func(phase string) {
		desc := agent.SwarmPhaseDescription(phase)
		if desc != "" {
			fmt.Fprintf(os.Stderr, "\n%s Phase [%s] - %s\n",
				terminal.InfoSymbol(), terminal.BoldOrange(phase), terminal.Muted(desc))
		} else {
			fmt.Fprintf(os.Stderr, "\n%s Phase [%s]\n",
				terminal.InfoSymbol(), terminal.BoldOrange(phase))
		}
		promptName := agent.SwarmPhasePrompt(phase)
		if promptName != "" {
			pp := agent.ResolveTemplatePath(promptName, settings.Agent.TemplatesDir)
			fmt.Fprintf(os.Stderr, "  %s prompt: %s %s\n\n",
				terminal.FunctionSymbol(), terminal.Orange(promptName), terminal.Muted("(path="+pp+")"))
		}
	}

	// Run swarm
	startedAt := time.Now()
	swarmRunner := agent.NewSwarmRunner(engine, repo)
	result, runErr := swarmRunner.Run(ctx, cfg)

	// A preflight failure is reported as itself (provider_missing /
	// preflight_failed in the error envelope): nothing ran, so there is no run
	// to describe.
	var preflightErr *agent.PreflightError
	if errors.As(runErr, &preflightErr) {
		webhook.FireAgenticScan(settings, repo, swarmAgenticScanUUID)
		return runErr
	}

	end := swarmRunEnd(ctx, runErr, result)
	outcome := &agentRunOutcome{
		Command:         "agent swarm",
		Mode:            "swarm",
		AgenticScanUUID: swarmAgenticScanUUID,
		ProjectUUID:     projectUUID,
		SessionDir:      sessionDir,
		Provider:        settings.Agent.Olium.DisplayProvider(),
		Model:           settings.Agent.Olium.Model,
		Repo:            repo,
		End:             end,
		StartedAt:       startedAt,
		Budget: agentRunBudget{
			MaxCommands:   swarmMaxCommands,
			TokenBudget:   swarmTokenBudget,
			MaxCostUSD:    swarmMaxCostUSD,
			MaxDurationMS: swarmMaxDuration.Milliseconds(),
			Exhausted:     end.BudgetExhausted || end.TimedOut,
		},
		AuditHarness: auditHarnessDoc,
	}
	if sdErr != nil {
		outcome.addError(fmt.Errorf("create session dir: %w", sdErr))
	}
	if result != nil {
		outcome.FindingCount = int64(result.TotalFindings)
		outcome.Budget.Stop = result.BudgetStop
		if end.TimedOut && outcome.Budget.Stop == "" {
			outcome.Budget.Stop = agent.BudgetStopWallTime
		}
		outcome.Warnings = append(outcome.Warnings, result.Warnings...)
		_, cost := engine.RunBudgetUsage()
		outcome.Usage = agentRunUsage{
			InputTokens:  int64(result.TokenUsage.InputTokens),
			OutputTokens: int64(result.TokenUsage.OutputTokens),
			CostUSD:      cost,
		}
	}
	if end.Err != nil {
		outcome.addError(fmt.Errorf("agent swarm failed: %w", end.Err))
	}

	if globalJSON {
		if docErr := emitAgentRunDocument(outcome); docErr != nil && end.Err == nil {
			return docErr
		}
	} else if result != nil && end.Err == nil {
		printSwarmResult(result)
	}

	if swarmUploadResults && end.Err == nil {
		uploadAgenticScanResults(settings, projectUUID, swarmAgenticScanUUID, sessionDir, repo)
	}

	webhook.FireAgenticScan(settings, repo, swarmAgenticScanUUID)

	if end.Err != nil {
		return fmt.Errorf("agent swarm failed: %w", end.Err)
	}
	_, jsonStatus := agentRunStatus(end)
	return agentRunExitError(jsonStatus, swarmAgenticScanUUID, outcome.Budget.Stop)
}

// swarmRunEnd classifies a finished swarm. A --max-duration deadline or a
// run budget is a designed stop: the swarm's phases had produced their work up
// to it, so it is reported (exit 5) rather than treated as a failure.
func swarmRunEnd(ctx context.Context, runErr error, result *agent.SwarmResult) database.AgenticRunEnd {
	end := database.AgenticRunEnd{}
	if result != nil {
		end.Degraded = result.Degraded
		end.BudgetExhausted = result.BudgetStop != ""
		end.TimedOut = result.TimedOut
	}
	if runErr != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		end.TimedOut = true
	}
	if end.TimedOut {
		end.BudgetExhausted = false
	}
	if runErr != nil && !end.TimedOut && !end.BudgetExhausted {
		end.Err = runErr
		end.Cancelled = errors.Is(ctx.Err(), context.Canceled)
	}
	return end
}

func buildSwarmInputs(ctx context.Context, repo *database.Repository, projectUUID string) ([]string, error) {
	var inputs []string

	if swarmTarget != "" {
		inputs = append(inputs, swarmTarget)
	}

	if swarmInput != "" {
		if swarmInput == "-" {
			data, err := readStdin()
			if err != nil {
				return nil, fmt.Errorf("failed to read from stdin: %w", err)
			}
			inputs = append(inputs, string(data))
		} else {
			inputs = append(inputs, swarmInput)
		}
	}

	// Plan-file request blocks: each is an independent raw HTTP seed.
	inputs = append(inputs, swarmPlanInputs...)

	var refs []string
	for _, uuid := range swarmRecordUUIDs {
		if uuid = strings.TrimSpace(uuid); uuid != "" {
			refs = append(refs, uuid)
		}
	}
	if len(refs) > 0 {
		// Unique prefixes resolve to full UUIDs: the input normalizer only
		// recognises a complete one.
		full, err := resolveRecordRefs(ctx, repo, refs, projectUUID)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, full...)
	}

	if swarmAllRecords {
		uuids, err := expandProjectRecordsFromQuery(ctx, repo, database.QueryFilters{ProjectUUID: projectUUID})
		if err != nil {
			//vigolium:not-usage database query failure
			return nil, fmt.Errorf("--all-records: %w", err)
		}
		if len(uuids) == 0 {
			//vigolium:not-usage project data state, not the command line
			return nil, fmt.Errorf("--all-records: no HTTP records in project %s", projectUUID)
		}
		fmt.Fprintf(os.Stderr, "%s --all-records expanded to %d HTTP records from project\n",
			terminal.InfoSymbol(), len(uuids))
		inputs = append(inputs, uuids...)
	}

	if swarmRecordsFrom != "" {
		filters, err := parseRecordsFromSpec(swarmRecordsFrom, projectUUID)
		if err != nil {
			return nil, usageErrorf("--records-from: %w", err)
		}
		uuids, err := expandProjectRecordsFromQuery(ctx, repo, filters)
		if err != nil {
			//vigolium:not-usage database query failure
			return nil, fmt.Errorf("--records-from: %w", err)
		}
		if len(uuids) == 0 {
			//vigolium:not-usage project data state, not the command line
			return nil, fmt.Errorf("--records-from %q matched 0 records in project %s", swarmRecordsFrom, projectUUID)
		}
		fmt.Fprintf(os.Stderr, "%s --records-from %q matched %d HTTP records\n",
			terminal.InfoSymbol(), swarmRecordsFrom, len(uuids))
		inputs = append(inputs, uuids...)
	}

	// Auto-detect stdin when no explicit input is provided
	if len(inputs) == 0 {
		data, ok, err := readStdinIfPiped()
		if err != nil {
			return nil, err
		}
		if ok {
			inputs = append(inputs, data)
		}
	}

	return dedupeStrings(inputs), nil
}

type swarmNativePhaseConfig struct {
	Target      string
	ProjectUUID string
	ScanUUID    string
	ConfigPath  string
	Verbose     bool
}

// newBrowserAuthCallback returns a closure that stores the auth-config.yaml
// path produced by the swarm's browser-auth phase into the shared
// generatedAuthConfig slot so downstream discovery + scan funcs see it.
// appTarget is non-empty only on the multi-app code path; included in the
// log line for cross-app debugging.
func newBrowserAuthCallback(generatedAuthConfig *string, appTarget string) func(string) error {
	return func(authConfigPath string) error {
		if authConfigPath == "" {
			return nil
		}
		*generatedAuthConfig = authConfigPath
		fields := []zap.Field{zap.String("path", authConfigPath)}
		if appTarget != "" {
			fields = append(fields, zap.String("app_target", appTarget))
		}
		zap.L().Info("Browser auth config wired into discovery/scan", fields...)
		return nil
	}
}

// buildAgentSwarmScanFunc creates a callback that runs the scan.
// When IsRescan=false, it runs a full scan (all phases, all modules) by default.
// When IsRescan=true, it restricts to dynamic-assessment with targeted modules.
// The onlyPhase and skipPhases parameters allow user control via --only/--skip flags.
// authConfigPath points to a generated auth-config.yaml from source analysis (may be empty).
func buildAgentSwarmScanFunc(settings *config.Settings, repo *database.Repository, phaseCfg swarmNativePhaseConfig, onlyPhase string, skipPhases []string, authConfigPath *string) agent.ScanFunc {
	return func(ctx context.Context, req agent.ScanRequest) error {
		opts := types.DefaultOptions()
		opts.Targets = []string{phaseCfg.Target}
		// The pipeline owns the run-unique scan_uuid and passes it via the
		// ScanRequest so it can attribute these findings to the run; fall back
		// to the configured one for any caller that doesn't set it.
		opts.ScanUUID = firstNonEmptyString(req.ScanUUID, phaseCfg.ScanUUID)
		opts.ProjectUUID = phaseCfg.ProjectUUID
		opts.ConfigPath = phaseCfg.ConfigPath
		opts.HeuristicsCheck = "none"
		opts.PassiveModules = []string{"all"}

		// Apply generated auth config from source analysis or custom instruction.
		// Use best-effort mode: AI-generated configs may be malformed, so session
		// init errors become warnings rather than aborting the scan.
		if authConfigPath != nil && *authConfigPath != "" {
			opts.AuthFiles = []string{*authConfigPath}
			opts.AuthBestEffort = true
		}

		if req.IsRescan {
			// Triage rescans: targeted dynamic-assessment only
			opts.OnlyPhase = "dynamic-assessment"
			opts.SkipIngestion = true
			opts.Modules = agent.ResolveModulesFromPlan(req.ModuleTags, req.ModuleIDs)
		} else {
			// Initial scan: honor the plan when it selected specific modules.
			opts.Modules = agent.ResolveModulesFromPlan(req.ModuleTags, req.ModuleIDs)
			if len(opts.Modules) == 0 {
				opts.Modules = []string{"all"}
			}
			// Apply user-specified phase control
			if onlyPhase != "" {
				opts.OnlyPhase = onlyPhase
			}
			if len(skipPhases) > 0 {
				opts.SkipPhases = skipPhases
			}
		}

		// Pass through verbose flag so dynamic-assessment traffic/finding lines are printed
		opts.Verbose = phaseCfg.Verbose

		// Clone settings to avoid mutating shared config
		settingsCopy := *settings
		mergeAgentExtensionDir(&settingsCopy.DynamicAssessment.Extensions, req.ExtensionDir)

		fmt.Fprintf(os.Stderr, "%s Scanning with modules: %s\n",
			terminal.GrbRed(terminal.SymbolSparkle),
			summarizeModules(opts.Modules))

		scanRunner, runErr := runner.New(opts)
		if runErr != nil {
			return runErr
		}
		defer scanRunner.Close()

		scanRunner.SetSettings(&settingsCopy)
		scanRunner.SetRepository(repo)
		return scanRunner.RunNativeScan()
	}
}

// buildSwarmDiscoverFunc creates a callback that runs discovery + spidering
// before the master agent planning phase. This expands the attack surface
// by crawling/spidering the target and populating the database with HTTP records.
func buildSwarmDiscoverFunc(settings *config.Settings, repo *database.Repository, phaseCfg swarmNativePhaseConfig, authConfigPath *string) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		// Defensive: target derivation upstream should populate phaseCfg.Target,
		// but if it slips through empty (e.g. a record UUID that didn't resolve),
		// don't waste a spider pass on "" — spitolas rejects an empty host with
		// "target URL must have a host" and the run hard-errors.
		if strings.TrimSpace(phaseCfg.Target) == "" {
			fmt.Fprintf(os.Stderr, "%s Discovery skipped: no target URL resolved from input\n",
				terminal.WarningSymbol())
			return nil
		}
		opts := types.DefaultOptions()
		opts.Targets = []string{phaseCfg.Target}
		opts.ScanUUID = phaseCfg.ScanUUID
		opts.ProjectUUID = phaseCfg.ProjectUUID
		opts.ConfigPath = phaseCfg.ConfigPath
		opts.OnlyPhase = "discovery"
		opts.DiscoverEnabled = true
		opts.SpideringEnabled = true
		opts.HeuristicsCheck = "basic"
		opts.Silent = true
		opts.ScanConfigPrinted = true

		// Apply generated auth config for authenticated crawling
		if authConfigPath != nil && *authConfigPath != "" {
			opts.AuthFiles = []string{*authConfigPath}
			opts.AuthBestEffort = true
		}

		fmt.Fprintf(os.Stderr, "%s Discovery & Spidering (expanding attack surface)\n",
			terminal.Aqua(terminal.SymbolSparkle))

		return runPhaseRunner(opts, settings, repo)
	}
}

// printSwarmResult renders the human-readable swarm summary to stderr. The
// --json path is handled by emitAgentScanJSONSummary at the call site, so this
// is only invoked in console mode.
func printSwarmResult(result *agent.SwarmResult) {
	fmt.Fprintf(os.Stderr, "\n%s %s\n",
		terminal.Aqua(terminal.SymbolSparkle),
		terminal.BoldAqua("Agentic scan (swarm) completed"))

	// Core stats line: duration, records, findings
	parts := []string{result.Duration.Round(time.Second).String()}
	if result.TotalRecords > 0 {
		parts = append(parts, fmt.Sprintf("%d records", result.TotalRecords))
	}
	findingsStr := fmt.Sprintf("%s findings", colorFindingCount(result.TotalFindings))
	if len(result.SeverityCounts) > 0 && result.TotalFindings > 0 {
		findingsStr += " (" + clicommon.FormatSeverityWithSymbols(result.SeverityCounts) + ")"
	}
	parts = append(parts, findingsStr)
	fmt.Fprintf(os.Stderr, "  %s\n", strings.Join(parts, " · "))

	// Plan summary (single line)
	if result.SwarmPlan != nil {
		planParts := []string{}
		if len(result.SwarmPlan.FocusAreas) > 0 {
			planParts = append(planParts, fmt.Sprintf("%d focus areas", len(result.SwarmPlan.FocusAreas)))
		}
		extCount := len(result.SwarmPlan.Extensions)
		if extCount > 0 {
			planParts = append(planParts, fmt.Sprintf("%d extensions", extCount))
		}
		if len(planParts) > 0 {
			fmt.Fprintf(os.Stderr, "  %s %s\n",
				terminal.Gray("Plan:"),
				terminal.Cyan(strings.Join(planParts, ", ")))
		}
	}

	// Triage summary (single line)
	if len(result.TriageResults) > 0 {
		fmt.Fprintf(os.Stderr, "  %s %s confirmed, %s false positives (%d iterations)\n",
			terminal.Gray("Triage:"),
			terminal.BoldGreen(fmt.Sprintf("%d", result.Confirmed)),
			terminal.Gray(fmt.Sprintf("%d", result.FalsePositives)),
			result.Iterations)
	}

	if result.Degraded {
		fmt.Fprintf(os.Stderr, "  %s %s warning(s)\n",
			terminal.Gray("Warnings:"),
			terminal.BoldYellow(fmt.Sprintf("%d", len(result.Warnings))))
	}

	// Session dir with plan file pointer
	if result.SessionDir != "" {
		shortDir := terminal.ShortenHome(result.SessionDir)
		fmt.Fprintf(os.Stderr, "  %s %s\n",
			terminal.Gray("Details:"),
			terminal.Muted(shortDir))
	}
}

// colorFindingCount returns a colored finding count based on severity.
func colorFindingCount(count int) string {
	s := fmt.Sprintf("%d", count)
	if count == 0 {
		return terminal.Green(s)
	}
	return terminal.BoldYellow(s)
}

// splitFocusArea splits a focus area string like "**Title**: description" into title and detail.
// It strips markdown bold markers from the title.
func splitFocusArea(area string) (string, string) {
	// Try "**Title**: detail" or "**Title** — detail"
	for _, sep := range []string{"**: ", "** — ", "** - "} {
		if idx := strings.Index(area, sep); idx > 0 {
			title := strings.TrimPrefix(area[:idx], "**")
			title = strings.TrimSuffix(title, "**")
			detail := area[idx+len(sep):]
			return strings.TrimSpace(title), strings.TrimSpace(detail)
		}
	}
	// Try "Title: detail" (no markdown)
	if idx := strings.Index(area, ": "); idx > 0 && idx < 60 {
		return area[:idx], area[idx+2:]
	}
	return area, ""
}

// buildSyntheticCheckpoint creates a checkpoint with all phases before the
// target marked as completed. This enables --start-from to skip earlier phases
// without a real resume directory. Returns an error for an unknown phase rather
// than silently marking every phase complete (which would skip the whole run).
func buildSyntheticCheckpoint(startFrom string) (*agent.SwarmCheckpoint, error) {
	// Ordered swarm phases
	allPhases := []string{
		agent.SwarmPhaseNormalize,
		agent.SwarmPhaseSourceAnalysis,
		agent.SwarmPhaseCodeAudit,
		agent.SwarmPhaseDiscover,
		agent.SwarmPhaseRecon,
		agent.SwarmPhasePlan,
		agent.SwarmPhaseExtension,
		agent.SwarmPhaseScan,
		agent.SwarmPhaseTriage,
	}

	var completed []string
	found := false
	for _, p := range allPhases {
		if p == startFrom {
			found = true
			break
		}
		completed = append(completed, p)
	}

	if !found {
		return nil, usageErrorf("unknown --start-from phase %q; valid phases: %s",
			startFrom, strings.Join(allPhases, ", "))
	}
	if len(completed) == 0 {
		// --start-from is the first phase: nothing to skip.
		return nil, nil
	}

	return &agent.SwarmCheckpoint{
		CompletedPhases: completed,
		Timestamp:       time.Now(),
	}, nil
}

func truncateSwarmInput(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// runSwarmFromPrompt parses a natural language prompt and runs swarm for each extracted app.
func runSwarmFromPrompt(cmd *cobra.Command, prompt string) error {
	// Parsing a natural-language prompt is a model call (and the guardrail is
	// another), so a dry run stops before both.
	if swarmDryRun {
		return printPromptDryRun(cmd, prompt)
	}
	settings, err := guardOrRefuseFromPrompt(cmdContext(cmd), prompt, swarmDisableGuardrail)
	if err != nil {
		return err
	}

	intent, engine, repo, err := parsePromptIntent(settings, prompt)
	if err != nil {
		return err
	}
	if intent.Cleanup != nil {
		defer intent.Cleanup.Cleanup()
	}

	// Forward the verbatim prompt to the operator agent as its primary
	// instruction. See the matching block in runAutopilotFromPrompt for why
	// we drop the LLM-paraphrased app.Instruction.
	swarmInstructionPrefix = intent.Raw
	for i := range intent.Apps {
		intent.Apps[i].Instruction = ""
	}

	// Single app: populate flags and re-enter the main flow.
	// Close the intent-parsing engine first so runAgentSwarm creates its own cleanly.
	if len(intent.Apps) == 1 {
		applyIntentToSwarmFlags(cmd, intent.Apps[0])
		return runAgentSwarm(cmd, nil)
	}

	// Multi-app: fan-out parallel runs using the already-created engine
	fmt.Fprintf(os.Stderr, "%s Parsed %d apps from prompt, running in parallel\n",
		terminal.InfoSymbol(), len(intent.Apps))
	return runMultiAppSwarm(cmdContext(cmd), cmd, engine, settings, repo, intent)
}

// applyAuthIntentToSwarm copies auth/browser signals extracted by the LLM intent
// parser into the swarm vars, without overwriting values already set. Shared by
// the NL-prompt path (applyIntentToSwarmFlags) and the explicit-flag path
// (extractPromptAuthIntentSwarm) now that swarm has no --credentials flag.
func applyAuthIntentToSwarm(app agent.AppIntent) {
	if app.AuthRequired || app.RequiresBrowser || app.Credentials != "" || len(app.CredentialSets) > 0 {
		swarmBrowserAuthRequired = true
	}
	if app.RequiresBrowser {
		swarmRequiresBrowser = true
		swarmBrowserAuth = true
	}
	if app.Credentials != "" && swarmCredentials == "" {
		swarmCredentials = app.Credentials
	}
	if len(app.CredentialSets) > 0 && len(swarmCredentialSets) == 0 {
		swarmCredentialSets = append([]agent.IntentCredentialSet(nil), app.CredentialSets...)
	}
	if app.BrowserStartURL != "" && swarmBrowserStartURL == "" {
		swarmBrowserStartURL = app.BrowserStartURL
	}
	if len(app.FocusRoutes) > 0 && len(swarmFocusRoutes) == 0 {
		swarmFocusRoutes = append([]string(nil), app.FocusRoutes...)
	}
}

// extractPromptAuthIntentSwarm pulls auth/browser signals out of the prompt on
// the explicit-flag path (where the prompt is passed verbatim and not parsed),
// mirroring autopilot's extractPromptAuthIntent. Best-effort: parse failures are
// logged and the run continues.
func extractPromptAuthIntentSwarm(settings *config.Settings, repo *database.Repository, prompt string) {
	if app, ok := parsePromptFirstApp(settings, repo, prompt, "swarm", swarmTarget, swarmSource); ok {
		applyAuthIntentToSwarm(app)
	}
}

// forceSwarmBrowserOn makes the browser unconditionally available for swarm
// (auth capture + --discover spidering), overriding the agent.browser.enable
// config default. Called from every swarm entry leg — single-app runAgentSwarm
// and multi-app runMultiAppSwarm — so the "always on" truth lives in one place
// (the two legs don't share a downstream chokepoint the way autopilot does).
func forceSwarmBrowserOn(settings *config.Settings) {
	enabled := true
	settings.Agent.Browser.Enable = &enabled
}

// resolveSwarmAuditHarness picks the nested audit harness for a swarm run from
// the resolved --audit / --piolium modes. Nothing runs unless one of them names
// a mode (and --source is set): an installed pi is never picked automatically
// and the intensity preset never turns one on. Piolium wins when both are set.
// The third result is the run document's audit_harness echo.
func resolveSwarmAuditHarness(auditMode, pioliumMode, source string, settingsAudit config.AuditAgentConfig) (*config.AuditAgentConfig, agent.HarnessSpec, *agentAuditHarness) {
	noAudit := auditMode == "" || auditMode == "off"
	auditDriverMode := auditMode
	if noAudit {
		auditDriverMode = ""
	}
	cfg, harness := agent.PickAuditHarness(pioliumMode, auditDriverMode, noAudit, source, settingsAudit)
	return cfg, harness, newAgentAuditHarness(auditMode, pioliumMode, cfg, harness)
}

// applyIntentToSwarmFlags populates swarm package-level flags from an AppIntent.
func applyIntentToSwarmFlags(cmd *cobra.Command, app agent.AppIntent) {
	swarmIntentApplied = true // NL path owns auth extraction; skip the explicit-path parse
	swarmTarget = app.Target
	swarmSource = app.SourcePath
	if app.Discover {
		swarmDiscover = true
	}
	if app.Focus != "" && swarmFocus == "" {
		swarmFocus = app.Focus
	}
	if app.Instruction != "" && swarmInstruction == "" {
		swarmInstruction = app.Instruction
	}
	// A nested audit harness runs only when the prompt explicitly asks for one
	// (the parser leaves both fields empty otherwise); explicit flags win.
	if app.Piolium != "" && !cmd.Flags().Changed("piolium") {
		swarmPiolium = app.Piolium
	}
	if app.Audit != "" && !cmd.Flags().Changed("audit") {
		swarmAudit = app.Audit
	}
	if app.Diff != "" && swarmDiff == "" {
		swarmDiff = app.Diff
	}
	if len(app.Files) > 0 && len(swarmFiles) == 0 {
		swarmFiles = app.Files
	}
	// Browser is always on for swarm, so app.Browser is a no-op here.
	applyAuthIntentToSwarm(app)
	if app.Intensity != "" && !cmd.Flags().Changed("intensity") {
		swarmIntensity = app.Intensity
	}
	fmt.Fprintf(os.Stderr, "%s Resolved: target=%s source=%s discover=%v\n",
		terminal.SuccessSymbol(),
		clicommon.ValueOrNone(swarmTarget),
		clicommon.ValueOrNone(terminal.ShortenHome(swarmSource)),
		swarmDiscover)
}

// runPhaseRunner creates a runner with the given options, executes it, and cleans up.
func runPhaseRunner(opts *types.Options, settings *config.Settings, repo *database.Repository) error {
	scanRunner, err := runner.New(opts)
	if err != nil {
		return err
	}
	defer scanRunner.Close()

	scanRunner.SetSettings(settings)
	scanRunner.SetRepository(repo)
	return scanRunner.RunNativeScan()
}

// summarizeModules returns a human-readable summary of selected modules.
func summarizeModules(mods []string) string {
	if len(mods) == 1 && mods[0] == "all" {
		return "all modules"
	}
	if len(mods) <= 5 {
		return strings.Join(mods, ", ")
	}
	return fmt.Sprintf("%d modules", len(mods))
}
