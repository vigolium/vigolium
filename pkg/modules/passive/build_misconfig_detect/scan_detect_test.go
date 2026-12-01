package build_misconfig_detect

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vigolium/vigolium/pkg/dedup"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"github.com/vigolium/vigolium/pkg/modules/modtest"
	"github.com/vigolium/vigolium/pkg/types/severity"
)

func TestNew(t *testing.T) {
	t.Parallel()
	m := New()
	require.NotNil(t, m)
	assert.Equal(t, ModuleID, m.ID())
	assert.Equal(t, ModuleName, m.Name())
}

// TestCanProcess_JS verifies a JavaScript content type is accepted.
func TestCanProcess_JS(t *testing.T) {
	t.Parallel()
	m := New()
	ctx := modtest.HTTPCtx("/app.js", "application/javascript", "console.log(1)")
	assert.True(t, m.CanProcess(ctx))
}

// TestScanPerRequest_SourceMaps drives a JS config exposing production source
// maps, which should be flagged as a build misconfiguration.
func TestScanPerRequest_SourceMaps(t *testing.T) {
	t.Parallel()
	m := New()
	body := `module.exports = { productionBrowserSourceMaps: true, reactStrictMode: false }`
	ctx := modtest.HTTPCtx("/next.config.js", "application/javascript", body)
	require.True(t, m.CanProcess(ctx))

	results, err := m.ScanPerRequest(ctx, &modkit.ScanContext{})
	require.NoError(t, err)
	require.NotEmpty(t, results)
	assert.Equal(t, ModuleID, results[0].ModuleID)
	assert.Contains(t, results[0].Info.Name, "Build Misconfiguration")
}

// TestScanPerRequest_DevStart drives a package.json with a dev-mode start
// script, which should be flagged.
func TestScanPerRequest_DevStart(t *testing.T) {
	t.Parallel()
	m := New()
	body := `{"scripts": {"start": "next dev", "build": "next build"}}`
	ctx := modtest.HTTPCtx("/package.json", "application/json", body)

	results, err := m.ScanPerRequest(ctx, &modkit.ScanContext{})
	require.NoError(t, err)
	require.NotEmpty(t, results)
	assert.Equal(t, severity.Medium, results[0].Info.Severity)
}

// TestScanPerRequest_NoPatternAboveMedium pins the severity cap: every pattern
// proves only that a served config file contains a setting, and none probes the
// consequence, so none may be rated on impact alone.
func TestScanPerRequest_NoPatternAboveMedium(t *testing.T) {
	t.Parallel()
	for _, mp := range misconfigPatterns {
		assert.LessOrEqual(t, mp.severity, severity.Medium, mp.name)
	}
}

// TestScanPerRequest_NonConfigBundle is a regression: a regular app bundle (not
// a config file by URL or anchor) that embeds a config-shaped string must NOT be
// flagged — attribution is required before the config regexes run.
func TestScanPerRequest_NonConfigBundle(t *testing.T) {
	t.Parallel()
	m := New()
	body := `var opts={sourcemap:true,images:{hostname:"**"}};render(opts);`
	ctx := modtest.HTTPCtx("/assets/index-uYP.js", "application/javascript", body)

	results, err := m.ScanPerRequest(ctx, &modkit.ScanContext{})
	require.NoError(t, err)
	assert.Empty(t, results)
}

// TestScanPerRequest_NonConfigFirstDoesNotSpendHostClaim covers the claim
// order: a host's first JS/JSON response is usually an app bundle, not a build
// config. It must not mark the host seen, or the config file that arrives later
// is never examined. Once a config has matched, the host is claimed.
func TestScanPerRequest_NonConfigFirstDoesNotSpendHostClaim(t *testing.T) {
	t.Parallel()
	mgr := dedup.NewManager()
	t.Cleanup(mgr.Close)
	scanCtx := &modkit.ScanContext{DedupManager: mgr}
	m := New()

	bundle := modtest.HTTPCtx("/assets/index-uYP.js", "application/javascript",
		`var opts={sourcemap:true,images:{hostname:"**"}};render(opts);`)
	results, err := m.ScanPerRequest(bundle, scanCtx)
	require.NoError(t, err)
	assert.Empty(t, results, "an app bundle is not a build config")

	config := modtest.HTTPCtx("/next.config.js", "application/javascript",
		`module.exports = { productionBrowserSourceMaps: true, reactStrictMode: false }`)
	results, err = m.ScanPerRequest(config, scanCtx)
	require.NoError(t, err)
	require.NotEmpty(t, results, "the config must still be examined after a non-config response of the same host")

	results, err = m.ScanPerRequest(config, scanCtx)
	require.NoError(t, err)
	assert.Empty(t, results, "the host is claimed once a config matched")
}

// TestScanPerRequest_Clean verifies a benign JS config produces no findings.
func TestScanPerRequest_Clean(t *testing.T) {
	t.Parallel()
	m := New()
	body := `module.exports = { reactStrictMode: true, poweredByHeader: false }`
	ctx := modtest.HTTPCtx("/next.config.js", "application/javascript", body)

	results, err := m.ScanPerRequest(ctx, &modkit.ScanContext{})
	require.NoError(t, err)
	assert.Empty(t, results)
}
