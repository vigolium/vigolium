package tag

import (
	"regexp"
)

// APIKeyMatcher detects API keys in response body.
type APIKeyMatcher struct {
	// Body patterns for common API key formats
	bodyPatterns []gatedPattern
}

// NewAPIKeyMatcher creates a new API key matcher.
func NewAPIKeyMatcher() *APIKeyMatcher {
	return &APIKeyMatcher{
		bodyPatterns: []gatedPattern{
			// Common API key patterns in JSON/text
			gated(`(?i)["']?api[-_]?key["']?\s*[:=]\s*["']?[A-Za-z0-9_-]{20,}["']?`, anyOf("apikey", "api-key", "api_key")),
			gated(`(?i)["']?secret[-_]?key["']?\s*[:=]\s*["']?[A-Za-z0-9_-]{20,}["']?`, anyOf("secretkey", "secret-key", "secret_key")),
			gated(`(?i)["']?access[-_]?key["']?\s*[:=]\s*["']?[A-Za-z0-9_-]{20,}["']?`, anyOf("accesskey", "access-key", "access_key")),
			gated(`(?i)["']?client[-_]?secret["']?\s*[:=]\s*["']?[A-Za-z0-9_-]{20,}["']?`, anyOf("clientsecret", "client-secret", "client_secret")),

			// AWS patterns
			gated(`AKIA[0-9A-Z]{16}`), // AWS Access Key ID

			// Google API Key pattern
			gated(`AIza[0-9A-Za-z_-]{35}`),

			// GitHub tokens
			gated(`gh[pousr]_[A-Za-z0-9_]{36,}`),  // GitHub PAT v2
			gated(`github_pat_[A-Za-z0-9_]{22,}`), // GitHub PAT (fine-grained)
			gated(`gho_[A-Za-z0-9_]{36,}`),        // GitHub OAuth
			gated(`ghp_[A-Za-z0-9_]{36,}`),        // GitHub Personal Access Token
			gated(`ghr_[A-Za-z0-9_]{36,}`),        // GitHub Refresh Token

			// Stripe API keys
			gated(`sk_live_[0-9a-zA-Z]{24,}`),
			gated(`pk_live_[0-9a-zA-Z]{24,}`),
			gated(`sk_test_[0-9a-zA-Z]{24,}`),
			gated(`pk_test_[0-9a-zA-Z]{24,}`),

			// Slack tokens
			gated(`xox[baprs]-[0-9A-Za-z-]{10,}`),

			// Generic long hex strings that look like keys
			{
				re: regexp.MustCompile(`(?i)["']?(?:api|auth|secret|private)[-_]?(?:key|token|secret)["']?\s*[:=]\s*["']?[a-f0-9]{32,}["']?`),
				needs: [][][]byte{
					anyOf("api", "auth", "secret", "private"),
					anyOf("key", "token", "secret"),
				},
				also: hasHexRun,
			},
		},
	}
}

// Tag returns the tag this matcher detects.
func (m *APIKeyMatcher) Tag() Tag {
	return TagHasAPIKey
}

// Match returns true if API key found in body.
func (m *APIKeyMatcher) Match(input *MatchInput) bool {
	// Check response body only
	if len(input.ResponseBody) == 0 {
		return false
	}

	lower := input.lowerResponseBody()
	for i := range m.bodyPatterns {
		if m.bodyPatterns[i].match(input.ResponseBody, lower) {
			return true
		}
	}

	return false
}

// Ensure APIKeyMatcher implements TagMatcher
var _ TagMatcher = (*APIKeyMatcher)(nil)
