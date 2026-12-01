package modkit

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// --safe's veto (RiskyPayloadsDenied) wins over both ways of allowing risky
// payloads: --intensity deep (DeepScan) and the operator's opt-in.
func TestRiskyPayloadsAllowed(t *testing.T) {
	cases := []struct {
		name string
		sc   *ScanContext
		want bool
	}{
		{"nil", nil, false},
		{"zero", &ScanContext{}, false},
		{"deep", &ScanContext{DeepScan: true}, true},
		{"opt-in", &ScanContext{AllowRiskyPayloads: true}, true},
		{"safe beats deep", &ScanContext{DeepScan: true, RiskyPayloadsDenied: true}, false},
		{"safe beats opt-in", &ScanContext{AllowRiskyPayloads: true, RiskyPayloadsDenied: true}, false},
		{"safe beats both", &ScanContext{DeepScan: true, AllowRiskyPayloads: true, RiskyPayloadsDenied: true}, false},
		{"safe alone", &ScanContext{RiskyPayloadsDenied: true}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, c.sc.RiskyPayloadsAllowed())
		})
	}
}
