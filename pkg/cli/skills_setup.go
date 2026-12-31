package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/contract"
	"github.com/vigolium/vigolium/pkg/terminal"
	"github.com/vigolium/vigolium/public"
)

// `skills setup|status|remove|show` set a coding agent up to use vigolium with
// two things: a skill and a session-start hook.
//
// The skill is linked, not copied: its SKILL.md keeps the bundle's frontmatter
// (which decides when an agent loads it) and otherwise says to run `vigolium
// skills show`, so its content is always this binary's. The hook runs
// `vigolium skills context`. An update therefore needs no reinstall unless the
// frontmatter or the hook command itself changed, which `skills status` and
// `doctor` report as stale.

// skillKindLinked is skillManifest.Kind of the short SKILL.md setup writes.
const skillKindLinked = "linked"

// setupAgent is a coding agent `skills setup` knows how to set up.
type setupAgent struct {
	Name      string // the argument, and the --agent value of skills install
	Title     string
	bin       string
	configDir func() (string, error)
	// hooksFile is the settings file the hook goes into, relative to the
	// agent's directory.
	hooksFile string
	// projectDir is that directory inside a project.
	projectDir string
	// afterHook is what the user still has to do for a new hook to run.
	afterHook string
}

var setupAgents = []setupAgent{
	{Name: "claude", Title: "Claude Code", bin: "claude", configDir: claudeConfigDir,
		hooksFile: "settings.json", projectDir: ".claude"},
	{Name: "codex", Title: "Codex", bin: "codex", configDir: codexConfigDir,
		hooksFile: "hooks.json", projectDir: ".codex",
		afterHook: "Codex runs a new hook only after you trust it: open /hooks in Codex"},
}

func findSetupAgent(name string) (setupAgent, bool) {
	for _, a := range setupAgents {
		if strings.EqualFold(a.Name, name) {
			return a, true
		}
	}
	return setupAgent{}, false
}

// detected reports whether the agent is on this machine: its directory exists
// or its command is on PATH.
func (a setupAgent) detected() bool {
	if dir, err := a.configDir(); err == nil {
		if info, serr := os.Stat(dir); serr == nil && info.IsDir() {
			return true
		}
	}
	_, err := exec.LookPath(a.bin)
	return err == nil
}

// paths are the skill directory and hook file of the agent in scope.
func (a setupAgent) paths(scope string) (skillDir, hookFile string, err error) {
	base, err := skillsInstallBaseDir(a.Name, scope)
	if err != nil {
		return "", "", err
	}
	dir := a.projectDir
	if strings.EqualFold(scope, "global") {
		if dir, err = a.configDir(); err != nil {
			return "", "", err
		}
	} else if dir, err = filepath.Abs(dir); err != nil {
		return "", "", err
	}
	return filepath.Join(base, defaultInstallSkill), filepath.Join(dir, a.hooksFile), nil
}

type skillsSetupOptions struct {
	Scope  string
	NoHook bool
	DryRun bool
}

var skillsSetupOpts = &skillsSetupOptions{}

var skillsSetupCmd = &cobra.Command{
	Use:   "setup [claude|codex...]",
	Short: "Install Vigolium's skill and hooks into agents",
	Long: `Install Vigolium's skill and session-start hook into coding agents. With no
name, sets up every supported agent found on this machine.

The skill is a short SKILL.md that has the agent run 'vigolium skills show',
so it always reads the guide of the installed version. The hook runs 'vigolium
skills context' when a session starts. It is added to the agent's own settings
file, beside whatever is already there:

  claude   ~/.claude/settings.json   (project: .claude/settings.json)
  codex    ~/.codex/hooks.json       (project: .codex/hooks.json)

$CLAUDE_CONFIG_DIR and $CODEX_HOME are honored. A full copy that 'skills
install' wrote is replaced by the short skill. A copy with local edits is left
alone unless --force, and one with no install manifest is moved aside to
<dir>.bak-<timestamp> first.`,
	Example: FormatExamples(
		"# Set up every agent found on this machine",
		"vigolium skills setup",
		"# Only Claude Code",
		"vigolium skills setup claude",
		"# For the current project instead of your whole account",
		"vigolium skills setup claude --scope project",
		"# The skill without the session-start hook",
		"vigolium skills setup --no-hook",
		"# See what would change",
		"vigolium skills setup --dry-run",
	),
	Args: cobra.ArbitraryArgs,
	RunE: runSkillsSetup,
}

var skillsRemoveCmd = &cobra.Command{
	Use:   "remove [claude|codex...]",
	Short: "Remove Vigolium's skill and hooks from agents",
	Long: `Remove what 'vigolium skills setup' installed. With no name, removes it from
every supported agent.

Only Vigolium's hook leaves the settings file. Files you added to the skill
directory are kept, and so is a skill with local edits or no install manifest,
unless --force.`,
	Example: FormatExamples(
		"# Remove it from every agent",
		"vigolium skills remove",
		"# Only from Codex",
		"vigolium skills remove codex",
		"# See what would go",
		"vigolium skills remove --dry-run",
	),
	Args: cobra.ArbitraryArgs,
	RunE: runSkillsRemove,
}

var skillsStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Report whether Vigolium's skill and hooks are installed",
	Long: `Report, for each supported agent, whether Vigolium's skill and session-start
hook are installed and current. The current project is listed when something is
installed in it.

current: up to date. stale: 'vigolium skills setup' refreshes it. modified:
edited since it was installed. missing: not installed.`,
	Example: FormatExamples(
		"vigolium skills status",
		"# As data",
		"vigolium skills status -j",
	),
	Args: cobra.NoArgs,
	RunE: runSkillsStatus,
}

var skillsShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Print the guide that Vigolium's skill gives agents",
	Long: `Print the guide the installed skill has an agent read. It names reference
files by topic: --ref prints one, --list-refs lists them with their sizes, and
--full prints the guide and every reference.`,
	Example: FormatExamples(
		"# The guide",
		"vigolium skills show",
		"# What else there is to read, and one of them",
		"vigolium skills show --list-refs",
		"vigolium skills show --ref recipes",
	),
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		if !globalJSON && len(skillsOpts.Refs) == 0 && !skillsOpts.ListRefs {
			fmt.Printf("%s\n\n", skillsShowNote)
		}
		return runSkillsGet(cmd, []string{defaultInstallSkill})
	},
}

// skillsShowNote tells a reader of the piped guide how to follow its links.
const skillsShowNote = "> A file named `references/<name>.md` below is printed by `vigolium skills show --ref <name>`."

// Hidden: the hook runs it, not a person.
var skillsContextCmd = &cobra.Command{
	Use:    "context",
	Short:  "Print the session context Vigolium's hook gives agents",
	Hidden: true,
	Args:   cobra.NoArgs,
	RunE:   runSkillsContext,
}

func init() {
	skillsCmd.AddCommand(skillsStatusCmd, skillsSetupCmd, skillsRemoveCmd, skillsShowCmd, skillsContextCmd)
	for _, c := range []*cobra.Command{skillsListCmd, skillsGetCmd, skillsInstallCmd, skillsUninstallCmd} {
		setAnnotation(c, helpUnlistedAnnotation, unlistedOlder)
	}

	for _, c := range []*cobra.Command{skillsSetupCmd, skillsRemoveCmd} {
		c.ValidArgs = []string{"claude", "codex"}
		c.Flags().StringVar(&skillsSetupOpts.Scope, "scope", "global", "Where: global (your account) or project (current folder)")
		c.Flags().BoolVar(&skillsSetupOpts.DryRun, "dry-run", false, "Show what would change, without writing anything")
	}
	skillsSetupCmd.Flags().BoolVar(&skillsSetupOpts.NoHook, "no-hook", false, "Install the skill only, without the session-start hook")

	skillsShowCmd.Flags().BoolVar(&skillsOpts.Full, "full", false, "Include every reference file")
	skillsShowCmd.Flags().StringArrayVar(&skillsOpts.Refs, "ref", nil, "Print only this reference file: recipes, recipes.md or references/recipes.md (repeatable)")
	skillsShowCmd.Flags().BoolVar(&skillsOpts.ListRefs, "list-refs", false, "List the guide's files with byte and line counts instead of printing them")

	registerCommandSchema(contract.Command{Name: "skills setup", Item: agentSetupView{},
		Description: "One item per agent: the skill and hook states found (status) and left (status_after)."})
	registerCommandSchema(contract.Command{Name: "skills remove", Item: agentSetupView{},
		Description: "One item per agent: the skill and hook states found (status) and left (status_after)."})
	registerCommandSchema(contract.Command{Name: "skills status", Item: agentStatusView{},
		Description: "One item per agent and scope: whether the skill and the session-start hook are installed and current."})
	registerCommandSchema(contract.Command{Name: "skills show", Item: skillGetItem{},
		Variants:    []contract.Variant{{Flag: "--list-refs", Item: skillFileView{}}},
		Description: "The guide in content, references under --full; one item per reference with --ref, or per file with --list-refs."})
	registerCommandSchema(contract.Command{Name: "skills context", Item: skillsContextView{}, ItemsKind: contract.ItemsObject,
		Description: "The text the session-start hook adds to an agent's context."})
}

// ---------------------------------------------------------------- linked skill

// linkedSkillBody follows the frontmatter of the SKILL.md setup installs.
const linkedSkillBody = `
# Vigolium

This skill's guide ships inside the vigolium CLI, so it matches the installed
version. Read it before you run any other vigolium command:

` + "```bash" + `
vigolium skills show               # the guide: commands, contract, workflow
vigolium skills show --list-refs   # the reference files it names
vigolium skills show --ref recipes # one of them
` + "```" + `

` + "`vigolium man <command>`" + ` prints a command's full page with every example.

If ` + "`vigolium`" + ` is not found, tell the user it is not installed and point them to
https://docs.vigolium.com.
`

// linkedSkillMarkdown is bundle b's frontmatter followed by linkedSkillBody.
func linkedSkillMarkdown(b bundledSkill) ([]byte, error) {
	raw, err := public.StaticFS.ReadFile(b.EmbedDir + "/SKILL.md")
	if err != nil {
		return nil, err
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	rest, ok := strings.CutPrefix(text, "---\n")
	front, _, closed := strings.Cut(rest, "\n---\n")
	if !ok || !closed {
		return nil, fmt.Errorf("%s/SKILL.md has no frontmatter", b.EmbedDir)
	}
	return []byte("---\n" + front + "\n---\n" + linkedSkillBody), nil
}

// linkedSkillDigest is the digest a current linked install of name records, ""
// when no such bundle ships.
func linkedSkillDigest(name string) string {
	b, ok := findBundle([]bundledSkill{{Name: defaultInstallSkill, EmbedDir: embedSkillsRoot + "/" + defaultInstallSkill}}, name)
	if !ok {
		return ""
	}
	md, err := linkedSkillMarkdown(b)
	if err != nil {
		return ""
	}
	return bundleDigest(linkedSkillFiles(md))
}

func linkedSkillFiles(md []byte) []skillManifestFile {
	return []skillManifestFile{{Path: "SKILL.md", SHA256: sha256Hex(md)}}
}

// isLinkedInstall reports whether the install at dest is one setup wrote.
func isLinkedInstall(dest string) bool {
	m, err := readSkillManifest(dest)
	return err == nil && m != nil && m.Kind == skillKindLinked
}

// skillDirIsSymlink reports whether dest itself is a link: the user pointed
// the skill at a copy of their own, which is not ours to write through.
func skillDirIsSymlink(dest string) bool {
	info, err := os.Lstat(dest)
	return err == nil && info.Mode()&fs.ModeSymlink != 0
}

// linkedInstallReason says why installLinkedSkill would leave dest alone
// ("current", "modified" or "symlink"), or "" when it would write.
func linkedInstallReason(dest string, prev skillInstallState, force bool) string {
	switch {
	case skillDirIsSymlink(dest):
		return "symlink"
	case prev.Status == skillStatusModified && !force:
		return skillStatusModified
	case prev.Status == skillStatusCurrent && isLinkedInstall(dest):
		return skillStatusCurrent
	}
	return ""
}

// installLinkedSkill writes the linked skill at dest. It has the signature of
// installSkillBundle and the same care: a stamped install is replaced in place
// (its listed files that are not ours any more pruned, files the user added
// kept), an unstamped one is moved aside, and an edited one is left alone
// without force. Unlike it, a stale copy or a full one needs no force: nothing
// of the user's is in either.
func installLinkedSkill(b bundledSkill, dest string, force bool, version, commit string, now time.Time) (skillInstallOutcome, error) {
	_, digest, err := bundleContents(b)
	if err != nil {
		return skillInstallOutcome{}, err
	}
	prev := inspectSkillInstall(dest, digest)
	out := skillInstallOutcome{Status: prev.Status, Version: prev.Version}
	if linkedInstallReason(dest, prev, force) != "" {
		return out, nil
	}
	md, err := linkedSkillMarkdown(b)
	if err != nil {
		return out, err
	}
	files := linkedSkillFiles(md)
	if prev.Status != skillStatusMissing {
		if prev.Manifest != nil {
			out.Pruned, err = pruneDroppedSkillFiles(dest, prev.Manifest, files)
		} else {
			out.Backup, err = backupLegacySkill(b.Name, dest, now)
		}
		if err != nil {
			return out, err
		}
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return out, err
	}
	if err := os.WriteFile(filepath.Join(dest, "SKILL.md"), md, 0o644); err != nil {
		return out, err
	}
	if err := writeSkillManifest(dest, &skillManifest{Name: b.Name, Kind: skillKindLinked, BinaryVersion: version,
		Commit: commit, BundleSHA256: bundleDigest(files), Files: files, InstalledAt: now.UTC().Format(time.RFC3339)}); err != nil {
		return out, fmt.Errorf("write %s: %w", skillManifestName, err)
	}
	out.Installed = true
	return out, nil
}

// ---------------------------------------------------------------- setup, remove

// agentPartView is what setup or remove did to the skill or the hook. reason
// says why it was left as it was: modified (local edits; --force), unstamped
// (no manifest; --force), symlink (yours to change) or no_hook (--no-hook).
type agentPartView struct {
	Path        string `json:"path"`
	Changed     bool   `json:"changed"`
	Status      string `json:"status"`
	StatusAfter string `json:"status_after"`
	Reason      string `json:"reason,omitempty"`
	Backup      string `json:"backup,omitempty"`
}

// agentSetupView is one agent in `skills setup -j` and `skills remove -j`.
type agentSetupView struct {
	Agent string        `json:"agent"`
	Scope string        `json:"scope"`
	Skill agentPartView `json:"skill"`
	Hook  agentPartView `json:"hook"`
	// Note is a step the user still has to take.
	Note string `json:"note,omitempty"`
}

func (v agentSetupView) changed() bool { return v.Skill.Changed || v.Hook.Changed }

// setupTargets resolves the agent arguments; none means the detected agents,
// or every one of them when all is set.
func setupTargets(names []string, all bool) ([]setupAgent, error) {
	if len(names) == 0 {
		var out []setupAgent
		for _, a := range setupAgents {
			if all || a.detected() {
				out = append(out, a)
			}
		}
		if len(out) == 0 {
			return nil, usageErrorf("skills setup: found neither Claude Code nor Codex on this machine; name one to set it up anyway: vigolium skills setup claude")
		}
		return out, nil
	}
	var out []setupAgent
	seen := map[string]bool{}
	for _, n := range names {
		a, ok := findSetupAgent(n)
		if !ok {
			return nil, usageErrorf("unknown agent %q (want: claude or codex; for another agentskills.io agent: vigolium skills install --agent agents)", n)
		}
		if !seen[a.Name] {
			seen[a.Name] = true
			out = append(out, a)
		}
	}
	return out, nil
}

func defaultSkillBundle() (bundledSkill, error) {
	skills, err := loadBundledSkills()
	if err != nil {
		return bundledSkill{}, err
	}
	b, ok := findBundle(skills, defaultInstallSkill)
	if !ok {
		return bundledSkill{}, fmt.Errorf("skill %q is not bundled", defaultInstallSkill)
	}
	return b, nil
}

func runSkillsSetup(cmd *cobra.Command, names []string) error {
	targets, err := setupTargets(names, false)
	if err != nil {
		return err
	}
	return runAgentSetup(cmd, "setup", targets, setupOneAgent)
}

func runSkillsRemove(cmd *cobra.Command, names []string) error {
	targets, err := setupTargets(names, true)
	if err != nil {
		return err
	}
	return runAgentSetup(cmd, "remove", targets, removeOneAgent)
}

// runAgentSetup applies one to every target. An agent that fails does not stop
// the others; the errors are returned together.
func runAgentSetup(cmd *cobra.Command, action string, targets []setupAgent,
	one func(setupAgent, bundledSkill) (agentSetupView, error)) error {
	b, err := defaultSkillBundle()
	if err != nil {
		return err
	}
	if _, err := skillsInstallBaseDir("claude", skillsSetupOpts.Scope); err != nil {
		return err // an unknown --scope, before anything is written
	}
	items := []agentSetupView{}
	var errs []error
	changed := false
	for _, a := range targets {
		view, oneErr := one(a, b)
		if oneErr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Title, oneErr))
		}
		changed = changed || view.changed()
		items = append(items, view)
		printAgentSetup(a, view)
	}
	if globalJSON {
		if !changed {
			action = "noop"
		}
		if err := emitMutation(cmd, "", mutationResult{Changed: changed && !skillsSetupOpts.DryRun, Action: action,
			DryRun: skillsSetupOpts.DryRun, Items: items}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func setupOneAgent(a setupAgent, b bundledSkill) (agentSetupView, error) {
	view, skillDir, hookFile, err := newAgentSetupView(a)
	if err != nil {
		return view, err
	}
	_, digest, err := bundleContents(b)
	if err != nil {
		return view, err
	}
	prev := inspectSkillInstall(skillDir, digest)
	reason := linkedInstallReason(skillDir, prev, globalForce)
	view.Skill.Status, view.Skill.StatusAfter = prev.Status, prev.Status
	switch {
	case reason != "":
		if reason != skillStatusCurrent {
			view.Skill.Reason = reason
		}
	case skillsSetupOpts.DryRun:
		view.Skill.Changed, view.Skill.StatusAfter = true, skillStatusCurrent
	default:
		res, instErr := installLinkedSkill(b, skillDir, globalForce, Version, Commit, time.Now())
		if instErr != nil {
			return view, instErr
		}
		view.Skill.Changed, view.Skill.StatusAfter, view.Skill.Backup = res.Installed, skillStatusCurrent, res.Backup
	}

	if skillsSetupOpts.NoHook {
		f, loadErr := loadHookFile(hookFile)
		if loadErr != nil {
			return view, loadErr
		}
		view.Hook.Status, view.Hook.StatusAfter, view.Hook.Reason = f.status(), f.status(), "no_hook"
		return view, nil
	}
	before, changed, err := ensureHook(hookFile, skillsSetupOpts.DryRun)
	if err != nil {
		return view, err
	}
	view.Hook.Changed, view.Hook.Status, view.Hook.StatusAfter = changed, before, hookStatusCurrent
	if changed {
		view.Note = a.afterHook
	}
	return view, nil
}

func removeOneAgent(a setupAgent, b bundledSkill) (agentSetupView, error) {
	view, skillDir, hookFile, err := newAgentSetupView(a)
	if err != nil {
		return view, err
	}
	// The hook goes first: it is the half that runs on its own.
	before, changed, hookErr := removeHook(hookFile, skillsSetupOpts.DryRun)
	if hookErr == nil {
		view.Hook.Changed, view.Hook.Status, view.Hook.StatusAfter = changed, before, hookStatusMissing
	}
	if skillDirIsSymlink(skillDir) {
		_, digest, _ := bundleContents(b)
		st := inspectSkillInstall(skillDir, digest).Status
		view.Skill.Status, view.Skill.StatusAfter, view.Skill.Reason = st, st, "symlink"
		return view, hookErr
	}
	res, err := uninstallSkillBundle(b, skillDir, globalForce, skillsSetupOpts.DryRun)
	if err != nil {
		return view, errors.Join(hookErr, err)
	}
	view.Skill.Changed, view.Skill.Status, view.Skill.StatusAfter = res.Removed, res.Status, res.StatusAfter
	if res.Reason != "not_installed" {
		view.Skill.Reason = res.Reason
	}
	return view, hookErr
}

// newAgentSetupView starts a's view with both states unknown, which is what an
// error leaves behind.
func newAgentSetupView(a setupAgent) (view agentSetupView, skillDir, hookFile string, err error) {
	scope := strings.ToLower(skillsSetupOpts.Scope)
	skillDir, hookFile, err = a.paths(scope)
	unknown := func(p string) agentPartView {
		return agentPartView{Path: p, Status: "unknown", StatusAfter: "unknown"}
	}
	return agentSetupView{Agent: a.Name, Scope: scope, Skill: unknown(skillDir), Hook: unknown(hookFile)}, skillDir, hookFile, err
}

func printAgentSetup(a setupAgent, v agentSetupView) {
	out := humanOut()
	_, _ = fmt.Fprintf(out, "%s\n", terminal.BoldCyan(a.Title))
	for _, p := range []struct {
		name string
		part agentPartView
	}{{"skill", v.Skill}, {"hook", v.Hook}} {
		sym, text := terminal.SuccessSymbol(), describeAgentPart(p.part)
		if p.part.Reason != "" && p.part.Reason != "no_hook" || p.part.Status == "unknown" {
			sym = terminal.WarningSymbol()
		}
		_, _ = fmt.Fprintf(out, "  %s %-5s %s  %s\n", sym, p.name, text, terminal.Gray(config.ContractPath(p.part.Path)))
		if p.part.Backup != "" {
			_, _ = fmt.Fprintf(out, "          the previous copy is at %s\n", terminal.Gray(config.ContractPath(p.part.Backup)))
		}
	}
	if v.Note != "" {
		_, _ = fmt.Fprintf(out, "  %s %s\n", terminal.TipSymbol(), v.Note)
	}
}

func describeAgentPart(p agentPartView) string {
	would := ""
	if skillsSetupOpts.DryRun {
		would = "would be "
	}
	switch {
	case p.Status == "unknown":
		return "not changed"
	case p.Reason == skillStatusModified:
		return "has local edits, left alone (--force overrides)"
	case p.Reason == "unstamped":
		return "was not installed by vigolium, left alone (--force overrides)"
	case p.Reason == "symlink":
		return "is a symlink, left alone"
	case p.Reason == "no_hook":
		return "skipped (--no-hook)"
	case p.Changed && p.StatusAfter == skillStatusMissing:
		return would + "removed"
	case p.Changed && p.Status == skillStatusMissing:
		return would + "installed"
	case p.Changed:
		return would + "updated"
	case p.StatusAfter == skillStatusMissing:
		return "not installed"
	}
	return "already up to date"
}

// ---------------------------------------------------------------- status

// agentStatusView is one agent and scope in `skills status -j`.
type agentStatusView struct {
	Agent    string `json:"agent"`
	Scope    string `json:"scope"`
	Detected bool   `json:"detected"`
	Skill    string `json:"skill"`
	// SkillKind is linked (skills setup) or copy (skills install); absent when
	// there is none.
	SkillKind string `json:"skill_kind,omitempty"`
	SkillPath string `json:"skill_path"`
	Hook      string `json:"hook"`
	HookPath  string `json:"hook_path"`
	// HookError says why the hook file could not be read (hook is unknown).
	HookError string `json:"hook_error,omitempty"`
}

func agentStatuses() ([]agentStatusView, error) {
	b, err := defaultSkillBundle()
	if err != nil {
		return nil, err
	}
	_, digest, err := bundleContents(b)
	if err != nil {
		return nil, err
	}
	out := []agentStatusView{}
	seen := map[string]bool{}
	for _, scope := range []string{"global", "project"} {
		for _, a := range setupAgents {
			skillDir, hookFile, err := a.paths(scope)
			if err != nil {
				return nil, err
			}
			if seen[skillDir] { // in $HOME the two scopes are one place
				continue
			}
			seen[skillDir] = true
			v := agentStatusView{Agent: a.Name, Scope: scope, Detected: a.detected(), SkillPath: skillDir, HookPath: hookFile,
				Skill: inspectSkillInstall(skillDir, digest).Status}
			if v.Skill != skillStatusMissing {
				v.SkillKind = "copy"
				if isLinkedInstall(skillDir) {
					v.SkillKind = skillKindLinked
				}
			}
			if f, err := loadHookFile(hookFile); err != nil {
				v.Hook, v.HookError = "unknown", err.Error()
			} else {
				v.Hook = f.status()
			}
			if scope == "project" && v.Skill == skillStatusMissing && v.Hook == hookStatusMissing {
				continue
			}
			out = append(out, v)
		}
	}
	return out, nil
}

func runSkillsStatus(cmd *cobra.Command, _ []string) error {
	views, err := agentStatuses()
	if err != nil {
		return err
	}
	if globalJSON {
		return emitRead(cmd, "", views, int64(len(views)), 0, len(views))
	}
	paint := func(s string) string {
		switch s {
		case skillStatusCurrent:
			return terminal.Green(s)
		case skillStatusMissing:
			return terminal.Gray(s)
		}
		return terminal.Yellow(s)
	}
	tbl := terminal.NewTableWithMaxWidth(globalWidth, "AGENT", "SCOPE", "SKILL", "HOOK", "SKILL PATH")
	refresh := false
	for _, v := range views {
		name := v.Agent
		if !v.Detected {
			name += " (not found)"
		}
		tbl.AddRow(terminal.Cyan(name), v.Scope, paint(v.Skill), paint(v.Hook), terminal.Gray(config.ContractPath(v.SkillPath)))
		refresh = refresh || v.Detected && (v.Skill != skillStatusCurrent || v.Hook != hookStatusCurrent)
	}
	tbl.Print()
	for _, v := range views {
		if v.HookError != "" {
			fmt.Printf("%s %s\n", terminal.WarningSymbol(), v.HookError)
		}
	}
	if refresh {
		fmt.Printf("\n%s Install or refresh: %s\n", terminal.InfoSymbol(), terminal.Gray("vigolium skills setup"))
	}
	return nil
}

// ---------------------------------------------------------------- context

// skillsContextView is `skills context -j`.
type skillsContextView struct {
	Context string `json:"context"`
}

// skillsContextTimeout bounds the store reads, well inside the hook's own
// timeout: a session waits for this.
const skillsContextTimeout = 3 * time.Second

func runSkillsContext(cmd *cobra.Command, _ []string) error {
	defer syncLogger()
	defer closeDatabaseOnExit()
	text := skillsContextText()
	if globalJSON {
		return emitObject(cmd, "", skillsContextView{Context: text})
	}
	fmt.Print(text)
	return nil
}

// skillsContextText is what an agent is told at the start of a session: that
// vigolium is here, how to learn it, and where it stands. It never fails: a
// store or config that cannot be read leaves those lines out.
func skillsContextText() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Vigolium %s, a web vulnerability scanner CLI, is installed. Before using it, load the %s skill or run `vigolium skills show`.\n",
		Version, defaultInstallSkill)
	if !stateExists() {
		sb.WriteString("It has no database yet; the first scan creates one.\n")
		return sb.String()
	}
	view, err := buildStatusView(skillsContextTimeout)
	if err != nil || view.DBError != "" {
		sb.WriteString("Its state could not be read; `vigolium doctor` says why.\n")
		return sb.String()
	}
	if c := view.Counts; c != nil && (c.Records < 0 || c.Findings < 0 || c.Scans < 0) {
		view.Counts = nil // the store did not answer in time
	}
	sb.WriteString("Current state (`vigolium status` refreshes it):\n")
	var state strings.Builder
	printStatusHuman(&state, view)
	for _, line := range strings.Split(strings.TrimSpace(terminal.StripANSI(state.String())), "\n") {
		sb.WriteString("  " + strings.ToValidUTF8(line, "") + "\n")
	}
	return sb.String()
}

// stateExists reports whether the store this invocation would read is there,
// so the hook never creates one. A server database is taken to exist.
func stateExists() bool {
	cfg, err := clicommon.ResolveDatabaseConfig(globalConfig, globalDB)
	if err != nil || cfg == nil || cfg.Driver == "postgres" {
		return true // reading it reports what is wrong
	}
	_, err = os.Stat(config.ExpandPath(cfg.SQLite.Path))
	return !errors.Is(err, fs.ErrNotExist)
}
