package modkit

import "sync"

// ScanLocal keeps one *T per ScanContext. A passive module that buffers across
// requests and acts on the buffer in Flush / FlushFindings holds its buffer in
// one of these instead of on the module itself: the registry shares a single
// module instance between every scan in the process, while the executor creates
// one ScanContext per run and hands that same pointer to ScanPerRequest and to
// the flush. Keying on it keeps one scan's flush from draining another scan's
// buffer.
//
// The zero value is ready to use. A nil ScanContext is a valid key.
type ScanLocal[T any] struct {
	mu sync.Mutex
	m  map[*ScanContext]*T
}

// Get returns sc's value, creating it with newT on first use.
func (s *ScanLocal[T]) Get(sc *ScanContext, newT func() *T) *T {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.m[sc]; ok {
		return v
	}
	if s.m == nil {
		s.m = make(map[*ScanContext]*T)
	}
	v := newT()
	s.m[sc] = v
	return v
}

// Take removes and returns sc's value, or nil when sc has none. A flush calls
// it once, so the value (and the ScanContext it is keyed on) can be collected.
func (s *ScanLocal[T]) Take(sc *ScanContext) *T {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[sc]
	if !ok {
		return nil
	}
	delete(s.m, sc)
	return v
}

// Len reports how many ScanContexts currently hold a value.
func (s *ScanLocal[T]) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}
