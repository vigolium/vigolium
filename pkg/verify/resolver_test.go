package verify

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/modules"
)

// A verify re-run is its own scan: a module with per-scan state must not be the
// registry's shared instance. Ordinary modules are returned as they are.
func TestDefaultModuleResolver_FreshPerScanInstance(t *testing.T) {
	const perScanID, plainID = "client-path-traversal-confirm", "forbidden-bypass"

	registryPerScan := modules.GetActiveModulesByIDs([]string{perScanID})
	require.Len(t, registryPerScan, 1)
	got := DefaultModuleResolver(perScanID)
	require.NotNil(t, got)
	assert.Equal(t, perScanID, got.ID())
	assert.NotSame(t, registryPerScan[0], got, "a per-scan module must be a fresh instance for each re-run")

	registryPlain := modules.GetActiveModulesByIDs([]string{plainID})
	require.Len(t, registryPlain, 1)
	got = DefaultModuleResolver(plainID)
	require.NotNil(t, got)
	assert.Equal(t, plainID, got.ID())
	assert.Same(t, registryPlain[0], got, "a module without per-scan state is the registry's instance")

	assert.Nil(t, DefaultModuleResolver("no-such-module"))
}
