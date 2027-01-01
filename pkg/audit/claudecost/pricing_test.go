package claudecost

import (
	"testing"
)

func TestPricingForKnownPrefix(t *testing.T) {
	cases := []struct {
		model string
		want  string
	}{
		{"claude-opus-4-7[1m]", "claude-opus-4"},
		{"claude-opus-4-5", "claude-opus-4"},
		{"claude-sonnet-4-6", "claude-sonnet-4"},
		{"claude-haiku-4-5-20251001", "claude-haiku-4"},
		// 5-series rows: ordering matters, since claude-opus-5 is a prefix of
		// claude-opus-5-5 and the two are priced differently.
		{"claude-opus-5", "claude-opus-5"},
		{"claude-opus-5[1m]", "claude-opus-5"},
		{"claude-opus-5-5", "claude-opus-5-5"},
		{"claude-sonnet-5", "claude-sonnet-5"},
		{"claude-fable-5", "claude-fable-5"},
		{"claude-fable-5-1", "claude-fable-5-1"},
		{"some-unknown-model", "default"},
		{"", "default"},
	}
	for _, c := range cases {
		if got := PricingFor(c.model); got.Model != c.want {
			t.Errorf("PricingFor(%q).Model = %q, want %q", c.model, got.Model, c.want)
		}
	}
}

func TestUsagePrice_PrefersExplicit5mBreakdown(t *testing.T) {
	// When ephemeral breakdown is present, CacheCreateTokens should NOT be
	// double-counted — only the 5m/1h fields feed into pricing.
	u := Usage{
		CacheCreateTokens:   2537, // aggregate, would double-count if used
		CacheCreate5mTokens: 2537,
	}
	got := u.Price("claude-opus-4-7")
	want := 2537 * 18.75 / 1_000_000.0
	if diff := got - want; diff > 1e-9 || diff < -1e-9 {
		t.Errorf("Price = %v, want %v", got, want)
	}
}

func TestPriceMatchesRealAuditDriverRunWithin1Percent(t *testing.T) {
	// Anchored to an observed audit lite run against VAmPI where the
	// Claude CLI reported total_cost_usd = 8.37 for main session usage
	// equivalent to the values below. Our local pricing should land
	// within 1% of that — a wider miss means the pricing table has
	// drifted out of sync with Anthropic's published rates.
	mainUsage := Usage{
		InputTokens:         123,
		OutputTokens:        2616,
		CacheReadTokens:     3_518_062,
		CacheCreateTokens:   156_217,
		CacheCreate5mTokens: 156_217,
	}
	cost := mainUsage.Price("claude-opus-4-7[1m]")
	const reported = 8.37
	diff := cost - reported
	if diff < 0 {
		diff = -diff
	}
	if diff/reported > 0.01 {
		t.Errorf("local estimate %.4f diverges from reported %.2f by %.2f%%", cost, reported, 100*diff/reported)
	}
}
