package server

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vigolium/vigolium/pkg/modules"
)

// A REST scan runs inside a long-lived server, so a module with per-scan state
// must not be the registry's shared instance. Ordinary modules are handed out
// as they are.
func TestGetFilteredModulesServer_FreshPerScanModules(t *testing.T) {
	const perScanID, plainID = "client-path-traversal-confirm", "forbidden-bypass"

	registryPerScan := modules.GetActiveModulesByIDs([]string{perScanID})
	require.Len(t, registryPerScan, 1)
	active, _ := getFilteredModulesServer([]string{perScanID}, true)
	require.Len(t, active, 1)
	assert.Equal(t, perScanID, active[0].ID())
	assert.NotSame(t, registryPerScan[0], active[0], "a per-scan module must be a fresh instance for each REST scan")

	registryPlain := modules.GetActiveModulesByIDs([]string{plainID})
	require.Len(t, registryPlain, 1)
	active, _ = getFilteredModulesServer([]string{plainID}, true)
	require.Len(t, active, 1)
	assert.Equal(t, plainID, active[0].ID())
	assert.Same(t, registryPlain[0], active[0], "a module without per-scan state is the registry's instance")
}
