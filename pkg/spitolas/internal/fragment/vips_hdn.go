package fragment

// CandidateElement represents a clickable element.
type CandidateElement struct {
	XPath       string
	Selector    string
	TagName     string
	Text        string
	Rect        Rect
	FragmentID  int  // ID of containing fragment
	IsProcessed bool // Whether this element has been clicked

	DuplicateAccess  int  // Number of duplicate access events
	EquivalentAccess int  // Number of equivalent access events
	DirectAccess     bool // Whether this element was directly accessed

	ClosestFragment    *Fragment // Closest fragment containing this element
	ClosestDomFragment *Fragment // Closest DOM fragment
}

// WasExplored returns true if this candidate was explored (direct, duplicate, or equivalent access).
func (c *CandidateElement) WasExplored() bool {
	return c.DirectAccess || c.DuplicateAccess > 0 || c.EquivalentAccess > 0
}

// IncrementDuplicateAccess increments both duplicate and equivalent access counters.
func (c *CandidateElement) IncrementDuplicateAccess() {
	c.DuplicateAccess++
	c.EquivalentAccess++
}

// IncrementEquivalentAccess increments only the equivalent access counter.
func (c *CandidateElement) IncrementEquivalentAccess() {
	c.EquivalentAccess++
}

// SetDirectAccess marks this element as directly accessed.
func (c *CandidateElement) SetDirectAccess(directAccess bool) {
	c.DirectAccess = directAccess
	c.IncrementDuplicateAccess()
}
