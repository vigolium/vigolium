package agenttypes

import "strings"

// Environment variables a child agent process (vigolium-audit, its bridge,
// pi) receives its credentials in. They are the names vigolium-audit's own
// --api-key / --oauth-token flags set before it starts the agent, so the
// environment is an exact stand-in for the flags — without putting the
// secret on a command line every local user can read. The log redactor
// masks the same names.
const (
	EnvAnthropicAPIKey      = "ANTHROPIC_API_KEY"
	EnvClaudeCodeOAuthToken = "CLAUDE_CODE_OAUTH_TOKEN"
	EnvOpenAIAPIKey         = "OPENAI_API_KEY"
)

// ProviderSecretEnv returns the KEY=VALUE entries that hand apiKey and
// oauthToken to a child driving agent: API key + codex → OPENAI_API_KEY,
// API key + any other agent (empty included) → ANTHROPIC_API_KEY, OAuth
// token → CLAUDE_CODE_OAUTH_TOKEN. The agent name is compared trimmed and
// case-insensitively. Empty secrets are omitted; returns nil when both are
// empty.
func ProviderSecretEnv(agent, apiKey, oauthToken string) []string {
	var env []string
	if apiKey != "" {
		name := EnvAnthropicAPIKey
		if strings.EqualFold(strings.TrimSpace(agent), string(AuditDriverAgentCodex)) {
			name = EnvOpenAIAPIKey
		}
		env = append(env, name+"="+apiKey)
	}
	if oauthToken != "" {
		env = append(env, EnvClaudeCodeOAuthToken+"="+oauthToken)
	}
	return env
}
