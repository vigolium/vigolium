package agent

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/internal/config"
)

func TestResolveAuditDriverInvocation_ProviderRouting(t *testing.T) {
	tests := []struct {
		name     string
		olium    config.OliumConfig
		override string
		want     AuditDriverInvocation
	}{
		{
			name:  "anthropic-api-key forwards LLMAPIKey",
			olium: config.OliumConfig{Provider: "anthropic-api-key", LLMAPIKey: "sk-ant-test"},
			want: AuditDriverInvocation{
				Agent: AuditDriverAgentClaude,
				Auth:  AuditDriverAuthFlags{APIKey: "sk-ant-test"},
			},
		},
		{
			name:  "anthropic-oauth forwards OAuthToken",
			olium: config.OliumConfig{Provider: "anthropic-oauth", OAuthToken: "oauth-token-xyz"},
			want: AuditDriverInvocation{
				Agent: AuditDriverAgentClaude,
				Auth:  AuditDriverAuthFlags{OAuthToken: "oauth-token-xyz"},
			},
		},
		{
			name:  "anthropic-cli inherits ambient auth (no flags)",
			olium: config.OliumConfig{Provider: "anthropic-cli"},
			want:  AuditDriverInvocation{Agent: AuditDriverAgentClaude},
		},
		{
			// Absolute path stays verbatim (ExpandPath is a no-op). The
			// tilde-expansion behavior is covered separately by
			// TestResolveAuditDriverInvocation_ExpandsCredPath.
			name:  "openai-codex-oauth forwards OAuthCredPath",
			olium: config.OliumConfig{Provider: "openai-codex-oauth", OAuthCredPath: "/srv/secrets/codex/auth.json"},
			want: AuditDriverInvocation{
				Agent: AuditDriverAgentCodex,
				Auth:  AuditDriverAuthFlags{OAuthCredFile: "/srv/secrets/codex/auth.json"},
			},
		},
		{
			name:  "openai-api-key forwards LLMAPIKey, agent=codex",
			olium: config.OliumConfig{Provider: "openai-api-key", LLMAPIKey: "sk-openai-test"},
			want: AuditDriverInvocation{
				Agent: AuditDriverAgentCodex,
				Auth:  AuditDriverAuthFlags{APIKey: "sk-openai-test"},
			},
		},
		{
			name:  "google-vertex routes to claude with no auth override",
			olium: config.OliumConfig{Provider: "google-vertex"},
			want:  AuditDriverInvocation{Agent: AuditDriverAgentClaude},
		},
		{
			name:     "providerOverride wins over olium provider",
			olium:    config.OliumConfig{Provider: "anthropic-cli"},
			override: "openai-codex-oauth",
			want:     AuditDriverInvocation{Agent: AuditDriverAgentCodex},
		},
		{
			name:  "empty provider defaults to claude",
			olium: config.OliumConfig{},
			want:  AuditDriverInvocation{Agent: AuditDriverAgentClaude},
		},
		{
			name:  "unknown provider defaults to claude (audit will error itself)",
			olium: config.OliumConfig{Provider: "futurelab-x9"},
			want:  AuditDriverInvocation{Agent: AuditDriverAgentClaude},
		},
		// REST callers pass req.Agent (a direct agent name) here as the
		// override. Without agent-name short-circuiting in
		// auditAgentSelFromProvider, "codex" would fall through to the
		// default and the audit CLI would launch with --agent claude
		// despite the request asking for codex — silently downgrading
		// the run. These cases pin the fix.
		{
			name:     "REST agent='codex' override resolves to codex",
			olium:    config.OliumConfig{Provider: "anthropic-cli"},
			override: "codex",
			want:     AuditDriverInvocation{Agent: AuditDriverAgentCodex},
		},
		{
			name:     "REST agent='claude' override resolves to claude",
			olium:    config.OliumConfig{Provider: "openai-codex-oauth", OAuthCredPath: "/x.json"},
			override: "claude",
			// override wins agent identity; auth-shape switch sees
			// "claude" (not a known provider name) → no olium auth
			// pulled in. BYOK override (variadic) would supply the
			// actual auth on a real run.
			want: AuditDriverInvocation{Agent: AuditDriverAgentClaude},
		},
		{
			name:     "REST agent='CODEX' (case-insensitive) resolves to codex",
			olium:    config.OliumConfig{},
			override: "CODEX",
			want:     AuditDriverInvocation{Agent: AuditDriverAgentCodex},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveAuditDriverInvocation(tc.olium, tc.override)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ResolveAuditDriverInvocation = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestAuditDriverInvocation_Args(t *testing.T) {
	tests := []struct {
		name string
		inv  AuditDriverInvocation
		want []string
	}{
		{
			name: "claude with no auth → just --agent",
			inv:  AuditDriverInvocation{Agent: AuditDriverAgentClaude},
			want: []string{"--agent", "claude"},
		},
		{
			// The key travels in the environment (AuditDriverAuthEnv).
			name: "claude with API key → just --agent",
			inv: AuditDriverInvocation{
				Agent: AuditDriverAgentClaude,
				Auth:  AuditDriverAuthFlags{APIKey: "sk-ant-x"},
			},
			want: []string{"--agent", "claude"},
		},
		{
			name: "claude with OAuth token → just --agent",
			inv: AuditDriverInvocation{
				Agent: AuditDriverAgentClaude,
				Auth:  AuditDriverAuthFlags{OAuthToken: "oat-x"},
			},
			want: []string{"--agent", "claude"},
		},
		{
			name: "codex with cred file",
			inv: AuditDriverInvocation{
				Agent: AuditDriverAgentCodex,
				Auth:  AuditDriverAuthFlags{OAuthCredFile: "/tmp/codex.json"},
			},
			want: []string{"--agent", "codex", "--oauth-cred-file", "/tmp/codex.json"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.inv.Args()
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Args = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAuditDriverInvocation_ArgsCarryNoSecret is the regression test for the
// API key / OAuth token reaching the vigolium-audit command line, which any
// local user can read for the whole run.
func TestAuditDriverInvocation_ArgsCarryNoSecret(t *testing.T) {
	const apiKey, oauthToken = "FAKE-API-KEY-0001", "FAKE-OAUTH-TOKEN-0001"
	for _, agent := range []AuditDriverAgent{AuditDriverAgentClaude, AuditDriverAgentCodex, ""} {
		for _, auth := range []AuditDriverAuthFlags{
			{APIKey: apiKey},
			{OAuthToken: oauthToken},
			{APIKey: apiKey, OAuthToken: oauthToken},
		} {
			args := AuditDriverInvocation{Agent: agent, Auth: auth}.Args()
			for _, a := range args {
				for _, secret := range []string{apiKey, oauthToken, "--api-key", "--oauth-token"} {
					if strings.Contains(a, secret) {
						t.Errorf("agent=%q auth=%+v: Args() = %v contains %q", agent, auth, args, secret)
					}
				}
			}
		}
	}
}

func TestResolveAuditDriverInvocation_AuthOverrideWins(t *testing.T) {
	// olium-derived APIKey is replaced when an oauth-token override is
	// passed; it does NOT survive alongside the override (replacement is
	// wholesale so a stale config value can't cross-wire onto an
	// override-driven run).
	got := ResolveAuditDriverInvocation(
		config.OliumConfig{Provider: "anthropic-api-key", LLMAPIKey: "sk-from-config"},
		"",
		AuthOverride{OAuthToken: "oat-from-flag"},
	)
	want := AuditDriverInvocation{
		Agent: AuditDriverAgentClaude,
		Auth:  AuditDriverAuthFlags{OAuthToken: "oat-from-flag"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestResolveAuditDriverInvocation_EmptyOverrideKeepsOliumAuth(t *testing.T) {
	got := ResolveAuditDriverInvocation(
		config.OliumConfig{Provider: "anthropic-api-key", LLMAPIKey: "sk-from-config"},
		"",
		AuthOverride{},
	)
	want := AuditDriverInvocation{
		Agent: AuditDriverAgentClaude,
		Auth:  AuditDriverAuthFlags{APIKey: "sk-from-config"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestResolveAuditDriverInvocation_ExpandsCredPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("no home dir: %v", err)
	}

	// Regression: openai-codex-oauth + the default "~/.codex/auth.json" was
	// forwarded to the vigolium-audit subprocess verbatim. The subprocess has
	// no shell to expand "~", so it couldn't open the file and exited 2.
	// olium's own codex loader expands it, so the same config worked for
	// autopilot/swarm but failed only on the audit leg.
	got := ResolveAuditDriverInvocation(
		config.OliumConfig{Provider: "openai-codex-oauth", OAuthCredPath: "~/.codex/auth.json"},
		"",
	)
	want := filepath.Join(home, ".codex", "auth.json")
	if got.Auth.OAuthCredFile != want {
		t.Fatalf("OAuthCredFile = %q, want expanded %q", got.Auth.OAuthCredFile, want)
	}
	for i, a := range got.Args() {
		if a == "--oauth-cred-file" && i+1 < len(got.Args()) && strings.HasPrefix(got.Args()[i+1], "~") {
			t.Fatalf("Args() forwarded an unexpanded path: %v", got.Args())
		}
	}

	// BYOK override cred files (which may arrive from @path indirection or a
	// config-sourced value, not just a shell-expanded flag) are expanded too.
	ov := ResolveAuditDriverInvocation(
		config.OliumConfig{Provider: "anthropic-cli"},
		"codex",
		AuthOverride{OAuthCredFile: "~/over.json", Agent: "codex"},
	)
	if wantOv := filepath.Join(home, "over.json"); ov.Auth.OAuthCredFile != wantOv {
		t.Fatalf("override OAuthCredFile = %q, want expanded %q", ov.Auth.OAuthCredFile, wantOv)
	}
}

func TestValidateAuditDriverInvocation(t *testing.T) {
	cases := []struct {
		name    string
		inv     AuditDriverInvocation
		wantErr bool
	}{
		{
			name: "codex + oauth-token is rejected (claude-only token)",
			inv: AuditDriverInvocation{
				Agent: AuditDriverAgentCodex,
				Auth:  AuditDriverAuthFlags{OAuthToken: "sk-ant-oat-x"},
			},
			wantErr: true,
		},
		{
			name: "claude + oauth-token is ok",
			inv: AuditDriverInvocation{
				Agent: AuditDriverAgentClaude,
				Auth:  AuditDriverAuthFlags{OAuthToken: "sk-ant-oat-x"},
			},
		},
		{
			name: "empty agent defaults to claude → oauth-token ok",
			inv:  AuditDriverInvocation{Auth: AuditDriverAuthFlags{OAuthToken: "sk-ant-oat-x"}},
		},
		{
			name: "codex + cred file is ok (api keys/cred files are agent-agnostic here)",
			inv: AuditDriverInvocation{
				Agent: AuditDriverAgentCodex,
				Auth:  AuditDriverAuthFlags{OAuthCredFile: "/x/auth.json"},
			},
		},
		{
			name: "codex + api key is ok",
			inv: AuditDriverInvocation{
				Agent: AuditDriverAgentCodex,
				Auth:  AuditDriverAuthFlags{APIKey: "sk-x"},
			},
		},
		{
			name: "no auth is ok",
			inv:  AuditDriverInvocation{Agent: AuditDriverAgentCodex},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ValidateAuditDriverInvocation(c.inv)
			if c.wantErr && err == nil {
				t.Errorf("expected error, got nil")
			}
			if !c.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestIsValidAuditDriverAgent(t *testing.T) {
	cases := map[string]bool{
		"claude": true,
		"codex":  true,
		"":       false,
		"opus":   false,
		"gpt":    false,
	}
	for s, want := range cases {
		if got := IsValidAuditDriverAgent(s); got != want {
			t.Errorf("IsValidAuditDriverAgent(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestForceAuditDriverAgent(t *testing.T) {
	// The defining property: --agent is a *pure agent selector*. It
	// flips inv.Agent but leaves the provider-derived auth alone, so
	// `--provider openai-codex-oauth --agent claude` runs claude
	// while still carrying codex's resolved cred file untouched.
	base := ResolveAuditDriverInvocation(
		config.OliumConfig{Provider: "openai-codex-oauth", OAuthCredPath: "/x/auth.json"},
		"", AuthOverride{},
	)
	if base.Agent != AuditDriverAgentCodex {
		t.Fatalf("precondition: expected codex from openai-codex-oauth, got %q", base.Agent)
	}

	cases := []struct {
		name     string
		override string
		want     AuditDriverAgent
	}{
		{"flip to claude", "claude", AuditDriverAgentClaude},
		{"keep codex", "codex", AuditDriverAgentCodex},
		{"case-insensitive + spaces", "  Claude ", AuditDriverAgentClaude},
		{"empty is a no-op", "", AuditDriverAgentCodex},
		{"invalid is a no-op", "opus", AuditDriverAgentCodex},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			inv := base // copy
			ForceAuditDriverAgent(&inv, c.override)
			if inv.Agent != c.want {
				t.Errorf("ForceAuditDriverAgent(%q): agent = %q, want %q", c.override, inv.Agent, c.want)
			}
			// Auth must survive the agent flip in every case.
			if !reflect.DeepEqual(inv.Auth, base.Auth) {
				t.Errorf("ForceAuditDriverAgent(%q): auth mutated: got %+v, want %+v", c.override, inv.Auth, base.Auth)
			}
		})
	}

	// nil receiver must not panic.
	ForceAuditDriverAgent(nil, "codex")
}
