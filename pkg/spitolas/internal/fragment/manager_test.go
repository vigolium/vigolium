package fragment

import (
	"testing"
)

// =============================================================================
// AddFragments / GetFragments Tests
// =============================================================================

func TestManagerGetFragmentsUnknownState(t *testing.T) {
	m := NewManager()

	frags := m.GetFragments("unknown")
	if frags != nil {
		t.Errorf("GetFragments(unknown) = %v, want nil", frags)
	}
}

// =============================================================================
// Helper Functions
// =============================================================================

func createManagerTestFragment(id int, domHash string) *Fragment {
	f := NewFragment(id, "/html/body", Rect{Width: 100, Height: 100}, 10)
	f.DOMHash = domHash
	return f
}

// =============================================================================
// Benchmark Tests
// =============================================================================

func BenchmarkManagerAddFragments(b *testing.B) {
	m := NewManager()
	frags := make([]*Fragment, 50)
	for i := 0; i < 50; i++ {
		frags[i] = createManagerTestFragment(i, string(rune('a'+i%26)))
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.AddFragments(string(rune('A'+i%26)), frags)
	}
}

func BenchmarkManagerGetFragments(b *testing.B) {
	m := NewManager()
	frags := make([]*Fragment, 50)
	for i := 0; i < 50; i++ {
		frags[i] = createManagerTestFragment(i, string(rune('a'+i%26)))
	}
	m.AddFragments("state1", frags)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.GetFragments("state1")
	}
}
