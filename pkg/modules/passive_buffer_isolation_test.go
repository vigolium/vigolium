package modules

import "testing"

// scanIsolatedBufferingModules are the passive modules that buffer across
// requests (Flusher / BatchFlusher) and have been checked to keep that buffer
// per scan (modkit.ScanLocal) with a test that two interleaved scans do not see
// each other's entries. A new buffering module fails this test until it is
// reviewed and added.
var scanIsolatedBufferingModules = map[string]bool{
	"anomaly-ranking":      true,
	"dependency-confusion": true,
	"surface-scoring":      true,
}

func TestBufferingPassiveModulesAreScanIsolated(t *testing.T) {
	seen := map[string]bool{}
	for _, m := range DefaultRegistry.GetPassiveModules() {
		_, flusher := m.(Flusher)
		_, batch := m.(BatchFlusher)
		if !flusher && !batch {
			continue
		}
		seen[m.ID()] = true
		if !scanIsolatedBufferingModules[m.ID()] {
			t.Errorf("passive module %q buffers across requests but is not listed in scanIsolatedBufferingModules; keep its buffer in a modkit.ScanLocal, add a two-scan test, then list it", m.ID())
		}
	}
	for id := range scanIsolatedBufferingModules {
		if !seen[id] {
			t.Errorf("%q is listed in scanIsolatedBufferingModules but no longer buffers (or is not registered); remove it", id)
		}
	}
}
