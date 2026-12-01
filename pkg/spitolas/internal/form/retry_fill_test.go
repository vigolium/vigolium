package form

import (
	"errors"
	"testing"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/action"
)

// retryFill is the whole fallback after a failed fill: one reset, one fill.
func TestRetryFillIsOnePass(t *testing.T) {
	mk := func(name string) *DetectedInput { return detectedInput(action.InputTypeText, name) }
	ok1, bad, refused, ok2 := mk("a"), mk("b"), mk("c"), mk("d")
	inputs := []*DetectedInput{ok1, bad, refused, ok2}

	resets, fills := 0, 0
	success, worked := retryFill(
		func(in []*DetectedInput) {
			resets++
			if len(in) != len(inputs) {
				t.Errorf("reset got %d inputs, want all %d", len(in), len(inputs))
			}
		},
		func(in []*DetectedInput) *FillInputsResult {
			fills++
			r := &FillInputsResult{}
			r.add(&FillResult{Input: ok1, Outcome: FillVerified})
			r.add(&FillResult{Input: bad, Error: errors.New("element not found")})
			r.add(&FillResult{Input: refused, Outcome: FillUnsupported, Error: ErrUploadNotPermitted})
			r.add(&FillResult{Input: ok2, Outcome: FillAttempted})
			return r
		},
		inputs,
	)
	if resets != 1 || fills != 1 {
		t.Errorf("resets=%d fills=%d, want exactly one of each", resets, fills)
	}
	if !success || len(worked) != 3 || worked[0] != ok1 || worked[1] != refused || worked[2] != ok2 {
		t.Errorf("success=%v worked=%d inputs, want true and [a c d]", success, len(worked))
	}

	allBad := func(in []*DetectedInput) *FillInputsResult {
		r := &FillInputsResult{}
		for _, d := range in {
			r.add(&FillResult{Input: d, Error: errors.New("element not found")})
		}
		return r
	}
	if success, worked := retryFill(func([]*DetectedInput) {}, allBad, inputs); success || worked != nil {
		t.Errorf("all inputs failed: success=%v worked=%v, want false and nil", success, worked)
	}
	if success, worked := retryFill(func([]*DetectedInput) { t.Error("reset called for no inputs") }, allBad, nil); success || worked != nil {
		t.Errorf("no inputs: success=%v worked=%v, want false and nil", success, worked)
	}
}
