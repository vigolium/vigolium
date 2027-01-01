package agent

import (
	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/piolium"
	"go.uber.org/zap"
)

// Audit configuration and harness resolution: deciding whether the audit agent
// runs, which mode/harness to use, and validating shared driver modes. Split
// out of audit_agent.go to separate config resolution from the scanner runtime.

// Audit is enabled by default when source code is available. Pass noAudit=true
// to force-disable it (--no-audit flag). When the passed mode is empty it falls
// back to agentCfg.EffectiveMode() (balanced by default).
// Returns nil when the audit agent should not run.
func ResolveAuditAgentConfig(noAudit bool, mode string, sourcePath string, agentCfg config.AuditAgentConfig) *config.AuditAgentConfig {
	// Explicit disable
	if noAudit {
		return nil
	}
	// No source code — audit has nothing to audit
	if sourcePath == "" {
		return nil
	}
	// Source is provided and not disabled: always enabled
	effectiveMode := mode
	if effectiveMode == "" {
		effectiveMode = agentCfg.EffectiveMode()
	}
	if effectiveMode == "" {
		// Defensive: EffectiveMode never returns "" today (it resolves to
		// balanced), but keep a non-empty floor in case that contract changes.
		effectiveMode = "balanced"
	}
	// Validate mode
	if !isValidAuditDriverMode(effectiveMode) {
		zap.L().Warn("Invalid audit mode, falling back to balanced", zap.String("mode", effectiveMode))
		effectiveMode = "balanced"
	}
	enabled := true
	return &config.AuditAgentConfig{
		Enable:       &enabled,
		Mode:         effectiveMode,
		SyncInterval: agentCfg.SyncInterval,
	}
}

// PickAuditHarness picks the audit cfg + harness pair to run from already-
// resolved mode strings. Piolium wins when its mode is non-empty/"off"
// (callers do their own auto-pick before invoking this — see the CLI's
// post-intensity switch and the server's resolveAutopilotAuditCfgServer).
// Returns (nil, zero-spec) when no audit should run.
func PickAuditHarness(pioliumMode, auditModeLocal string, auditNoAudit bool, sourcePath string, settingsAudit config.AuditAgentConfig) (*config.AuditAgentConfig, HarnessSpec) {
	if cfg := ResolvePioliumAuditConfig(pioliumMode, sourcePath); cfg != nil {
		return cfg, piolium.DefaultHarness()
	}
	if cfg := ResolveAuditAgentConfig(auditNoAudit, auditModeLocal, sourcePath, settingsAudit); cfg != nil {
		return cfg, DefaultAuditHarness()
	}
	return nil, HarnessSpec{}
}

// ResolvePioliumAuditConfig is the piolium counterpart of
// ResolveAuditAgentConfig: returns nil when the audit should not run
// (mode empty/"off" or no source). The returned cfg is intentionally
// minimal — Platform and StreamDecoder are auto-installed inside
// StartAuditAgent based on the harness it receives.
func ResolvePioliumAuditConfig(mode, sourcePath string) *config.AuditAgentConfig {
	if mode == "" || mode == "off" {
		return nil
	}
	if sourcePath == "" {
		return nil
	}
	if !piolium.IsValidMode(mode) {
		zap.L().Warn("Invalid piolium mode, falling back to lite", zap.String("mode", mode))
		mode = "lite"
	}
	enabled := true
	return &config.AuditAgentConfig{
		Enable: &enabled,
		Mode:   mode,
	}
}

// isValidAuditDriverMode returns true for recognized audit modes.
// "scan" is accepted as a legacy alias for "balanced"; EffectiveMode()
// normalizes it when the slash command is dispatched.
func isValidAuditDriverMode(mode string) bool {
	switch mode {
	case "lite", "balanced", "scan", "deep", "mock", "confirm", "merge", "revisit", "reinvest":
		return true
	default:
		return false
	}
}
