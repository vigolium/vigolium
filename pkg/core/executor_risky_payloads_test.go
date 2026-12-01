package core

import "testing"

// The executor is where the runner's switches become the scan context modules
// read. --safe's veto has to survive that hand-off: a --safe scan at
// --intensity deep sets DeepScan (for deep's read-only breadth) and must still
// refuse risk:high payloads.
func TestExecutorCarriesRiskyPayloadVeto(t *testing.T) {
	cases := []struct {
		name string
		cfg  ExecutorConfig
		want bool
	}{
		{"default", ExecutorConfig{Workers: 1}, false},
		{"deep", ExecutorConfig{Workers: 1, DeepScan: true}, true},
		{"opt-in", ExecutorConfig{Workers: 1, AllowRiskyPayloads: true}, true},
		{"safe beats deep", ExecutorConfig{Workers: 1, DeepScan: true, DenyRiskyPayloads: true}, false},
		{"safe beats opt-in", ExecutorConfig{Workers: 1, AllowRiskyPayloads: true, DenyRiskyPayloads: true}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := NewExecutor(c.cfg, &sliceSource{}, nil, nil)
			if got := e.scanCtx.RiskyPayloadsAllowed(); got != c.want {
				t.Errorf("RiskyPayloadsAllowed() = %v, want %v", got, c.want)
			}
			if e.scanCtx.DeepScan != c.cfg.DeepScan {
				t.Errorf("DeepScan = %v, want %v (the veto must not switch deep off)", e.scanCtx.DeepScan, c.cfg.DeepScan)
			}
		})
	}
}
