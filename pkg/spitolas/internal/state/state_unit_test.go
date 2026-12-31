package state

import "testing"

func TestStateOnURLAndRootFragmentHash(t *testing.T) {
	ResetCounter()
	s := New("http://test.com", "", "dom", 0)
	if s.OnURL {
		t.Error("OnURL should default to false")
	}
	s.SetOnURL(true)
	if !s.OnURL {
		t.Error("OnURL should be true")
	}
	s.SetRootFragmentHash("abc123")
	if s.RootFragmentHash != "abc123" {
		t.Errorf("RootFragmentHash = %q, want %q", s.RootFragmentHash, "abc123")
	}
}
