package state

import (
	"crypto/sha256"
	"fmt"
	"sync/atomic"
	"time"
)

var stateCounter uint64

// CandidateElementIface represents a candidate element for state storage.
// Uses interface to avoid import cycle with action package.
// At runtime, stored values are *action.CandidateElement.
type CandidateElementIface interface {
	GetIdentificationPair() (how string, value string)
	WasExplored() bool
	SetDirectAccess(direct bool)
}

// State represents a crawl state (DOM snapshot).
type State struct {
	ID          string // SHA256(strippedDOM)[:16]
	Name        string // "state_001", etc
	URL         string // Page URL when captured
	StrippedDOM string // Normalized DOM for comparison
	// StructID is the SimHash of the DOM's tag-path shingles:
	// renderings of one template sit within a few bits of each other.
	StructID uint64
	// RawHTML is the page's full HTML. The crawler clears it once the state is
	// built (DropRawHTML) unless config.KeepRawHTML is set: nothing in a crawl
	// reads it, and at the default state cap it held hundreds of megabytes.
	RawHTML   string
	rawSize   int       // length of the HTML the state was built from
	Depth     int       // Crawl depth from index
	CreatedAt time.Time // When state was discovered

	// Near-duplicate tracking
	NearestStateID  string  // ID of most similar state
	DistToNearest   float64 // Distance to nearest state
	IsNearDuplicate bool    // True if differs only in dynamic content

	OnURL bool

	RootFragmentHash string
}

// New creates a new state from URL, raw HTML, and stripped DOM.
func New(url, rawHTML, strippedDOM string, depth int) *State {
	// Generate ID from stripped DOM hash
	hash := sha256.Sum256([]byte(strippedDOM))
	id := fmt.Sprintf("%x", hash[:8])

	// Generate sequential name
	num := atomic.AddUint64(&stateCounter, 1)
	name := fmt.Sprintf("state_%03d", num)

	return &State{
		ID:               id,
		Name:             name,
		URL:              url,
		StrippedDOM:      strippedDOM,
		StructID:         StructSimHash(strippedDOM),
		RawHTML:          rawHTML,
		rawSize:          len(rawHTML),
		Depth:            depth,
		CreatedAt:        time.Now(),
		NearestStateID:   "",
		DistToNearest:    0,
		IsNearDuplicate:  false,
		OnURL:            false,
		RootFragmentHash: "",
	}
}

// NewIndex creates the index (initial) state.
func NewIndex(url, rawHTML, strippedDOM string) *State {
	s := New(url, rawHTML, strippedDOM, 0)
	s.Name = "index"
	return s
}

// IsIndex returns true if this is the index state.
func (s *State) IsIndex() bool {
	return s.Depth == 0 || s.Name == "index"
}

// SetNearestState sets the nearest state information.
func (s *State) SetNearestState(stateID string, distance float64) {
	s.NearestStateID = stateID
	s.DistToNearest = distance
}

// MarkAsNearDuplicate marks this state as a near-duplicate.
func (s *State) MarkAsNearDuplicate() {
	s.IsNearDuplicate = true
}

// Clone creates a copy of the state.
func (s *State) Clone() *State {
	return &State{
		ID:               s.ID,
		Name:             s.Name,
		URL:              s.URL,
		StrippedDOM:      s.StrippedDOM,
		StructID:         s.StructID,
		RawHTML:          s.RawHTML,
		rawSize:          s.rawSize,
		Depth:            s.Depth,
		CreatedAt:        s.CreatedAt,
		NearestStateID:   s.NearestStateID,
		DistToNearest:    s.DistToNearest,
		IsNearDuplicate:  s.IsNearDuplicate,
		OnURL:            s.OnURL,
		RootFragmentHash: s.RootFragmentHash,
	}
}

// SetOnURL sets whether state was reached via URL navigation.
func (s *State) SetOnURL(onURL bool) {
	s.OnURL = onURL
}

// SetRootFragmentHash sets the root fragment hash for comparison.
func (s *State) SetRootFragmentHash(hash string) {
	s.RootFragmentHash = hash
}

// Equals returns true if two states have the same ID.
func (s *State) Equals(other *State) bool {
	if other == nil {
		return false
	}
	return s.ID == other.ID
}

// DOMSize returns the length of the stripped DOM.
func (s *State) DOMSize() int {
	return len(s.StrippedDOM)
}

// RawSize returns the length of the raw HTML the state was built from, whether
// or not the HTML itself is still held.
func (s *State) RawSize() int {
	return s.rawSize
}

// DropRawHTML releases the full HTML and keeps its size. Call it before the
// state is shared with other goroutines.
func (s *State) DropRawHTML() {
	s.RawHTML = ""
}

// ResetCounter resets the state counter (for testing).
func ResetCounter() {
	atomic.StoreUint64(&stateCounter, 0)
}
