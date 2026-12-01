package modules

import "testing"

// TestFreshenPerScan: a module implementing PerScanModule is swapped for a new
// instance, every other module passes through as the same value, and the input
// slice (which usually carries the registry singletons) is left alone.
func TestFreshenPerScan(t *testing.T) {
	const perScanID, plainID = "client-path-traversal-confirm", "forbidden-bypass"

	perScan := GetActiveModulesByIDs([]string{perScanID})
	if len(perScan) == 0 {
		t.Fatalf("active module %q is not registered", perScanID)
	}
	plain := GetActiveModulesByIDs([]string{plainID})
	if len(plain) == 0 {
		t.Fatalf("active module %q is not registered", plainID)
	}
	if _, ok := perScan[0].(PerScanModule); !ok {
		t.Fatalf("%q no longer implements PerScanModule; pick another module for this test", perScanID)
	}
	if _, ok := plain[0].(PerScanModule); ok {
		t.Fatalf("%q now implements PerScanModule; pick another module for this test", plainID)
	}

	in := []ActiveModule{perScan[0], plain[0]}
	out := FreshenPerScan(in)

	if len(out) != len(in) {
		t.Fatalf("length changed: got %d, want %d", len(out), len(in))
	}
	if out[0] == in[0] {
		t.Errorf("%q should be a fresh instance, not the registry singleton", perScanID)
	}
	if out[0].ID() != perScanID {
		t.Errorf("fresh instance has ID %q, want %q", out[0].ID(), perScanID)
	}
	if out[1] != in[1] {
		t.Errorf("%q is not a per-scan module and should pass through unchanged", plainID)
	}
	if in[0] != perScan[0] || in[1] != plain[0] {
		t.Error("FreshenPerScan mutated its input slice")
	}
}

// TestBrowserConfirmModulesArePerScan: a module that owns a modkit.BrowserBudget
// must be a fresh instance per scan, because the budget's total never goes back
// down. Add a module's id here when it starts using the budget.
func TestBrowserConfirmModulesArePerScan(t *testing.T) {
	for _, id := range []string{"xss-stored", "xss-dom-confirm", "client-path-traversal-confirm"} {
		mods := GetActiveModulesByIDs([]string{id})
		if len(mods) != 1 {
			t.Errorf("active module %q is not registered", id)
			continue
		}
		if _, ok := mods[0].(PerScanModule); !ok {
			t.Errorf("%q owns a browser budget but does not implement PerScanModule", id)
		}
	}
}
