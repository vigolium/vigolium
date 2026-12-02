package fragment

import (
	"sync"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/action"
)

// Manager tracks fragments across states and manages their lifecycle.
type Manager struct {
	mu sync.RWMutex

	// All known fragments by their DOM hash
	fragments map[string]*Fragment

	// Only contains global (unique) fragments, not duplicates
	globalFragments []*Fragment

	// HIGH PRIORITY FIX: Add index by ID for O(1) lookup instead of O(N²)
	// Fragment ID -> DOM hash mapping for reverse lookup
	fragmentIDToHash map[int]string

	// State ID -> Fragment IDs mapping
	stateFragments map[string][]int

	// Each entry is a set of state IDs that are near-duplicates of each other
	nearDuplicates []map[string]bool
}

// NewManager creates a new fragment manager.
func NewManager() *Manager {
	return &Manager{
		fragments:        make(map[string]*Fragment),
		globalFragments:  make([]*Fragment, 0),
		fragmentIDToHash: make(map[int]string),
		stateFragments:   make(map[string][]int),
		nearDuplicates:   make([]map[string]bool, 0),
	}
}

// setAccessLocked transfers access info from related fragments.
// Must be called with lock held.
func (m *Manager) setAccessLocked(fragment *Fragment) {
	if fragment.IsGlobal {
		// Global fragment: transfer from equivalents
		for _, equiv := range fragment.EquivalentFragments {
			if equiv == fragment {
				continue
			}
			fragment.transferEquivalentAccess(equiv)
		}
	} else {
		// Duplicate fragment: transfer from global + all duplicates + equivalents
		for _, dup := range m.getDuplicateFragmentsLocked(fragment) {
			if dup == fragment {
				continue
			}
			fragment.transferDuplicateAccess(dup)
		}
		for _, equiv := range m.getEquivalentFragmentsLocked(fragment) {
			if equiv == fragment {
				continue
			}
			fragment.transferEquivalentAccess(equiv)
		}
	}

	// Transfer from ND2 fragments
	for _, nd2 := range fragment.ND2FragmentRefs {
		fragment.transferEquivalentAccess(nd2)
	}
}

// setCoverageLocked transfers coverage info from related fragments.
// Must be called with lock held.
func (m *Manager) setCoverageLocked(fragment *Fragment) {
	if fragment.AccessTransferred {
		return
	}

	if fragment.IsGlobal {
		for _, equiv := range fragment.EquivalentFragments {
			if equiv == fragment {
				continue
			}
			fragment.transferCoverage(equiv)
		}
	} else {
		for _, dup := range m.getDuplicateFragmentsLocked(fragment) {
			if dup == fragment {
				continue
			}
			fragment.transferCoverage(dup)
		}
	}
}

// Helper methods for Fragment access transfer

func (f *Fragment) transferDuplicateAccess(other *Fragment) {
	// Transfer access info from duplicate fragment
	if other.DirectAccess {
		f.DirectAccess = true
	}
	f.DuplicateCount += other.DuplicateCount
}

func (f *Fragment) transferEquivalentAccess(other *Fragment) {
	// Transfer access info from equivalent fragment (less weight)
	f.EquivalentCount += other.EquivalentCount
}

func (f *Fragment) transferCoverage(other *Fragment) {
	// Transfer coverage info from other fragment
	if other.AccessCount > 0 {
		f.AccessCount += other.AccessCount
	}
}

// getDuplicateFragmentsLocked returns all duplicate fragments for the given fragment.
// Must be called with lock held.
func (m *Manager) getDuplicateFragmentsLocked(fragment *Fragment) []*Fragment {
	if fragment == nil {
		return []*Fragment{}
	}

	if fragment.IsGlobal {
		// If global, return all duplicates
		result := make([]*Fragment, 0, len(fragment.DuplicateFragments)+1)
		result = append(result, fragment) // Include self
		result = append(result, fragment.DuplicateFragments...)
		return result
	}

	// If not global, get the global fragment first
	if len(fragment.DuplicateFragments) == 0 {
		return []*Fragment{fragment}
	}

	globalFragment := fragment.DuplicateFragments[0]
	result := make([]*Fragment, 0, len(globalFragment.DuplicateFragments)+1)
	result = append(result, globalFragment)
	result = append(result, globalFragment.DuplicateFragments...)
	return result
}

// getEquivalentFragmentsLocked returns all equivalent fragments for the given fragment.
// Must be called with lock held.
func (m *Manager) getEquivalentFragmentsLocked(fragment *Fragment) []*Fragment {
	if fragment == nil {
		return []*Fragment{}
	}

	// If not global, get equivalents from global fragment
	var target *Fragment
	if !fragment.IsGlobal && len(fragment.DuplicateFragments) > 0 {
		target = fragment.DuplicateFragments[0]
	} else {
		target = fragment
	}

	// Get all equivalents and their duplicates
	seen := make(map[*Fragment]bool)
	result := make([]*Fragment, 0)

	for _, equiv := range target.EquivalentFragments {
		if !seen[equiv] {
			seen[equiv] = true
			result = append(result, equiv)
		}
		// Also add duplicates of equivalent
		for _, dup := range equiv.DuplicateFragments {
			if !seen[dup] {
				seen[dup] = true
				result = append(result, dup)
			}
		}
	}

	return result
}

// AddFragments registers fragments for a state.
func (m *Manager) AddFragments(stateID string, frags []*Fragment) {
	m.mu.Lock()
	defer m.mu.Unlock()

	ids := make([]int, len(frags))
	for i, frag := range frags {
		ids[i] = frag.ID

		// Track by DOM hash
		if existing, ok := m.fragments[frag.DOMHash]; ok {
			existing.AccessCount++
		} else {
			m.fragments[frag.DOMHash] = frag.Clone()
		}

		// HIGH PRIORITY FIX: Maintain ID -> hash index for O(1) lookup
		m.fragmentIDToHash[frag.ID] = frag.DOMHash
	}

	m.stateFragments[stateID] = ids
}

// GetFragments returns fragments for a state.
func (m *Manager) GetFragments(stateID string) []*Fragment {
	m.mu.RLock()
	defer m.mu.RUnlock()

	ids, ok := m.stateFragments[stateID]
	if !ok {
		return nil
	}

	frags := make([]*Fragment, 0, len(ids))
	for _, id := range ids {
		// HIGH PRIORITY FIX: O(1) lookup via ID -> hash index instead of O(N²)
		if hash, ok := m.fragmentIDToHash[id]; ok {
			if frag, ok := m.fragments[hash]; ok {
				frags = append(frags, frag.Clone())
			}
		}
	}

	return frags
}

// GetStats returns fragment statistics.
func (m *Manager) GetStats() FragmentStats {
	m.mu.RLock()
	defer m.mu.RUnlock()

	stats := FragmentStats{
		TotalFragments:   len(m.fragments),
		GlobalFragments:  len(m.globalFragments),
		TotalStates:      len(m.stateFragments),
		DynamicFragments: 0,
		StaticFragments:  0,
	}

	for _, frag := range m.fragments {
		if frag.IsDynamic {
			stats.DynamicFragments++
		} else {
			stats.StaticFragments++
		}
	}

	return stats
}

// FragmentStats holds fragment statistics.
type FragmentStats struct {
	TotalFragments   int
	GlobalFragments  int
	TotalStates      int
	DynamicFragments int
	StaticFragments  int
}

// updateInfluenceLocked updates the influence of a fragment and recursively propagates
// UP the entire parent chain.
// Must be called with lock held.
func (m *Manager) updateInfluenceLocked(fragment *Fragment, accessType AccessType) {
	if fragment == nil {
		return
	}

	parent := fragment.Parent
	if parent == nil && fragment.ParentID >= 0 {
		// Fallback: resolve via ParentID + hash lookup (for cloned fragments without pointers)
		if parentHash, ok := m.fragmentIDToHash[fragment.ParentID]; ok {
			parent = m.fragments[parentHash]
		}
	}
	if parent != nil {
		m.updateInfluenceLocked(parent, accessType)
	}

	if fragment.InfluencePtr == nil {
		return
	}

	switch accessType {
	case AccessTypeDirect:
		fragment.Influence -= 1.0
	case AccessTypeDuplicate:
		fragment.Influence -= 0.5
	case AccessTypeEquivalent:
		fragment.Influence -= 0.25
	}
}

// RecordAccess records access to a candidate element and propagates to related fragments.
// Returns true if access was successfully recorded.
func (m *Manager) RecordAccess(element *CandidateElement, stateFragments []*Fragment, rootFragment *Fragment) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Set access if root fragment exists and access not yet transferred
	if rootFragment != nil && !rootFragment.AccessTransferred {
		m.setAccessForStateLocked(stateFragments)
	}

	// Mark element as directly accessed
	element.SetDirectAccess(true)

	coveredCandidates := make([]*CandidateElement, 0)
	closestFragment := m.getClosestFragmentLocked(element, stateFragments)

	if closestFragment == nil {
		return false
	}

	m.updateInfluenceLocked(closestFragment, AccessTypeDirect)

	// Record duplicate access
	m.recordDuplicateAccessLocked(element, &coveredCandidates, closestFragment)

	// Record equivalent access
	m.recordEquivalentAccessLocked(element, &coveredCandidates, closestFragment)

	// domAccessNeed = closestFragment.getFragmentParentNode() == null
	//     || state.getClosestDomFragment(element).getId() != state.getClosestFragment(element).getId()
	closestDomFragment := m.getClosestDomFragmentLocked(element, stateFragments)
	// In Go, we check if Parent is nil (fragment has no single parent DOM node)
	domAccessNeed := closestFragment.Parent == nil ||
		(closestDomFragment != nil && closestDomFragment.ID != closestFragment.ID)

	if domAccessNeed && closestDomFragment != nil {
		// Second round of duplicate + equivalent access via DOM fragment
		m.recordDuplicateAccessLocked(element, &coveredCandidates, closestDomFragment)
		m.recordEquivalentAccessLocked(element, &coveredCandidates, closestDomFragment)
	}

	// which has access to stateID for near-duplicate lookup.
	return true
}

// recordNearDuplicateAccessLocked records equivalent access on near-duplicate partner states.
// Must be called with lock held.
func (m *Manager) recordNearDuplicateAccessLocked(element *CandidateElement, stateID string, rootFragment *Fragment) {
	if rootFragment == nil {
		return
	}

	// Check if state has near-duplicates
	ndStates := m.getNearDuplicateStatesLocked(stateID)
	if len(ndStates) == 0 {
		return
	}

	coveredCandidates := make([]*CandidateElement, 0)

	for _, ndStateID := range ndStates {
		if ndStateID == stateID {
			continue
		}

		// Get root fragment of the ND partner state
		ndFragments := m.getFragmentsForStateLocked(ndStateID)
		var ndRootFragment *Fragment
		for _, frag := range ndFragments {
			if frag.ParentID == 0 || frag.Parent == nil {
				ndRootFragment = frag
				break
			}
		}
		if ndRootFragment == nil {
			continue
		}

		// via DOM node matching. In Go, we match by XPath/selector since we lack live DOM nodes.
		found := false
		for _, candidate := range ndRootFragment.CandidateElements {
			if candidate == nil {
				continue
			}
			// Check if this candidate is already covered
			alreadyCovered := false
			for _, existing := range coveredCandidates {
				if existing == candidate {
					alreadyCovered = true
					break
				}
			}
			if alreadyCovered {
				continue
			}
			// Match by XPath or selector
			if (element.XPath != "" && candidate.XPath == element.XPath) ||
				(element.Selector != "" && candidate.Selector == element.Selector) {
				candidate.EquivalentAccess++
				coveredCandidates = append(coveredCandidates, candidate)
				m.updateInfluenceLocked(ndRootFragment, AccessTypeEquivalent)
				found = true
			}
		}
		_ = found
	}
}

// getNearDuplicateStatesLocked returns all ND partner state IDs (lock held).
func (m *Manager) getNearDuplicateStatesLocked(stateID string) []string {
	var result []string
	for _, set := range m.nearDuplicates {
		if set[stateID] {
			for id := range set {
				result = append(result, id)
			}
			return result
		}
	}
	return nil
}

// getFragmentsForStateLocked returns fragments for a state (lock held).
func (m *Manager) getFragmentsForStateLocked(stateID string) []*Fragment {
	ids, ok := m.stateFragments[stateID]
	if !ok {
		return nil
	}
	result := make([]*Fragment, 0, len(ids))
	for _, id := range ids {
		if hash, ok := m.fragmentIDToHash[id]; ok {
			if frag, ok := m.fragments[hash]; ok {
				result = append(result, frag)
			}
		}
	}
	return result
}

// RecordElementAccess records access to an action.CandidateElement for a state.
// This is the primary API called from Crawler after firing an action.
func (m *Manager) RecordElementAccess(element *action.CandidateElement, stateID string) bool {
	if element == nil {
		return false
	}

	// Get fragments for this state
	stateFragments := m.GetFragments(stateID)
	if len(stateFragments) == 0 {
		return false
	}

	// Find root fragment (first fragment with no parent or the largest one)
	var rootFragment *Fragment
	for _, frag := range stateFragments {
		if frag.ParentID == 0 {
			rootFragment = frag
			break
		}
	}
	if rootFragment == nil && len(stateFragments) > 0 {
		rootFragment = stateFragments[0]
	}

	// Convert action.CandidateElement to fragment.CandidateElement for internal use
	fragElement := &CandidateElement{
		XPath:            "",
		Selector:         "",
		TagName:          element.TagName,
		Text:             element.Text,
		DirectAccess:     false,
		DuplicateAccess:  0,
		EquivalentAccess: 0,
	}

	// Get identification for selector/xpath
	if ident := element.GetIdentification(); ident != nil {
		if ident.How == action.HowXPath {
			fragElement.XPath = ident.Value
			fragElement.Selector = "" // Clear CSS when XPath is used
		} else {
			fragElement.Selector = ident.Value
			fragElement.XPath = "" // Clear XPath when CSS/other is used
		}
	}

	// Call the internal RecordAccess with converted element
	result := m.RecordAccess(fragElement, stateFragments, rootFragment)

	m.mu.Lock()
	m.recordNearDuplicateAccessLocked(fragElement, stateID, rootFragment)
	m.mu.Unlock()

	return result
}

// setAccessForStateLocked transfers access info for all fragments in a state.
// Must be called with lock held.
func (m *Manager) setAccessForStateLocked(stateFragments []*Fragment) {
	for _, fragment := range stateFragments {
		if !fragment.IsUseful() {
			continue
		}
		m.setAccessLocked(fragment)
		m.setCoverageLocked(fragment)
		fragment.SetAccessTransferred(true)
	}
}

// getClosestFragmentLocked finds the closest fragment containing the element.
// Must be called with lock held.
func (m *Manager) getClosestFragmentLocked(element *CandidateElement, stateFragments []*Fragment) *Fragment {
	if element.ClosestFragment != nil {
		return element.ClosestFragment
	}

	var closestFragment *Fragment
	smallestArea := float64(-1)

	for _, frag := range stateFragments {
		// Check if element is within fragment bounds
		if m.fragmentContainsElementLocked(frag, element) {
			area := frag.Rect.Width * frag.Rect.Height
			if smallestArea < 0 || area < smallestArea {
				smallestArea = area
				closestFragment = frag
			}
		}
	}

	if closestFragment != nil {
		element.ClosestFragment = closestFragment
	}

	return closestFragment
}

// getClosestDomFragmentLocked finds the closest DOM-tree fragment containing the element.
// DOM fragments use XPath-based containment (DOM tree hierarchy) rather than visual bounds.
// Must be called with lock held.
func (m *Manager) getClosestDomFragmentLocked(element *CandidateElement, stateFragments []*Fragment) *Fragment {
	if element.ClosestDomFragment != nil {
		return element.ClosestDomFragment
	}

	var closestDomFragment *Fragment
	longestXPath := 0

	for _, frag := range stateFragments {
		// Check DOM tree containment via XPath prefix matching
		if len(frag.XPath) > 0 && len(element.XPath) >= len(frag.XPath) {
			if element.XPath[:len(frag.XPath)] == frag.XPath {
				// Prefer the deepest (most specific) fragment in DOM tree
				if len(frag.XPath) > longestXPath {
					longestXPath = len(frag.XPath)
					closestDomFragment = frag
				}
			}
		}
	}

	if closestDomFragment != nil {
		element.ClosestDomFragment = closestDomFragment
	}

	return closestDomFragment
}

// fragmentContainsElementLocked checks if a fragment contains the element.
// Must be called with lock held.
func (m *Manager) fragmentContainsElementLocked(frag *Fragment, element *CandidateElement) bool {
	// Check XPath containment
	if len(frag.XPath) > 0 && len(element.XPath) >= len(frag.XPath) {
		if element.XPath[:len(frag.XPath)] == frag.XPath {
			return true
		}
	}

	// Check rect containment
	fragRect := frag.Rect
	elemRect := element.Rect

	return elemRect.X >= fragRect.X &&
		elemRect.Y >= fragRect.Y &&
		elemRect.X+elemRect.Width <= fragRect.X+fragRect.Width &&
		elemRect.Y+elemRect.Height <= fragRect.Y+fragRect.Height
}

// recordDuplicateAccessLocked records duplicate access for related fragments.
// Must be called with lock held.
func (m *Manager) recordDuplicateAccessLocked(element *CandidateElement, coveredCandidates *[]*CandidateElement, closestFragment *Fragment) {
	duplicateFragments := m.getDuplicateFragmentsLocked(closestFragment)

	for _, dupFragment := range duplicateFragments {
		if dupFragment == closestFragment {
			continue
		}

		// Find equivalent candidate in duplicate fragment
		dupCandidates := m.recordDuplicateCandidateAccessLocked(element, closestFragment, dupFragment, *coveredCandidates)

		for _, dupCandidate := range dupCandidates {
			if !containsCandidate(*coveredCandidates, dupCandidate) {
				*coveredCandidates = append(*coveredCandidates, dupCandidate)
				dupFragment.RecordAccess(AccessTypeDuplicate)
			}
		}
	}
}

// recordEquivalentAccessLocked records equivalent access for related fragments.
// Must be called with lock held.
func (m *Manager) recordEquivalentAccessLocked(element *CandidateElement, coveredCandidates *[]*CandidateElement, closestFragment *Fragment) {
	equivalentFragments := m.getEquivalentFragmentsLocked(closestFragment)

	for _, equivFragment := range equivalentFragments {
		if equivFragment == closestFragment || !equivFragment.IsUseful() {
			continue
		}

		// Find equivalent candidate in equivalent fragment
		equivCandidates := m.recordEquivalentCandidateAccessLocked(element, closestFragment, equivFragment, *coveredCandidates)

		for _, equivCandidate := range equivCandidates {
			if !containsCandidate(*coveredCandidates, equivCandidate) {
				*coveredCandidates = append(*coveredCandidates, equivCandidate)
				equivFragment.RecordAccess(AccessTypeEquivalent)
			}
		}
	}
}

// recordDuplicateCandidateAccessLocked finds and records equivalent candidates in duplicate fragment.
// Must be called with lock held.
func (m *Manager) recordDuplicateCandidateAccessLocked(element *CandidateElement, sourceFragment, targetFragment *Fragment, coveredCandidates []*CandidateElement) []*CandidateElement {
	result := make([]*CandidateElement, 0)

	// For duplicates, find candidate with same relative position
	for _, candidate := range targetFragment.CandidateElements {
		if containsCandidate(coveredCandidates, candidate) {
			continue
		}

		// Match by relative XPath position within fragment
		if m.matchCandidateByPositionLocked(element, candidate, sourceFragment, targetFragment) {
			candidate.IncrementDuplicateAccess()
			result = append(result, candidate)
		}
	}

	return result
}

// recordEquivalentCandidateAccessLocked finds and records equivalent candidates in equivalent fragment.
// Must be called with lock held.
func (m *Manager) recordEquivalentCandidateAccessLocked(element *CandidateElement, sourceFragment, targetFragment *Fragment, coveredCandidates []*CandidateElement) []*CandidateElement {
	result := make([]*CandidateElement, 0)

	// For equivalents, match by tag + text similarity
	for _, candidate := range targetFragment.CandidateElements {
		if containsCandidate(coveredCandidates, candidate) {
			continue
		}

		// Match by tag and similar properties
		if m.matchCandidateBySimilarityLocked(element, candidate) {
			candidate.IncrementEquivalentAccess()
			result = append(result, candidate)
		}
	}

	return result
}

// matchCandidateByPositionLocked matches candidates by position within their fragments.
// Must be called with lock held.
func (m *Manager) matchCandidateByPositionLocked(source, target *CandidateElement, sourceFragment, targetFragment *Fragment) bool {
	// Same relative XPath structure
	if len(sourceFragment.XPath) == 0 || len(targetFragment.XPath) == 0 {
		return false
	}

	// Check if same tag and relative position
	if source.TagName != target.TagName {
		return false
	}

	// Extract relative XPath (suffix after fragment XPath)
	var sourceRelative, targetRelative string
	if len(source.XPath) > len(sourceFragment.XPath) {
		sourceRelative = source.XPath[len(sourceFragment.XPath):]
	}
	if len(target.XPath) > len(targetFragment.XPath) {
		targetRelative = target.XPath[len(targetFragment.XPath):]
	}

	return sourceRelative == targetRelative
}

// matchCandidateBySimilarityLocked matches candidates by content similarity.
// Must be called with lock held.
func (m *Manager) matchCandidateBySimilarityLocked(source, target *CandidateElement) bool {
	// Same tag name
	if source.TagName != target.TagName {
		return false
	}

	// Similar text content (for links/buttons)
	if source.Text == target.Text && source.Text != "" {
		return true
	}

	// Similar selector structure
	if source.Selector == target.Selector && source.Selector != "" {
		return true
	}

	return false
}

// containsCandidate checks if a candidate is in the list.
func containsCandidate(list []*CandidateElement, candidate *CandidateElement) bool {
	for _, c := range list {
		if c == candidate || (c.XPath == candidate.XPath && c.XPath != "") {
			return true
		}
	}
	return false
}
