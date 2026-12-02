package fragment

import (
	"testing"
)

// =============================================================================
// =============================================================================

func TestNewVisualBlock(t *testing.T) {
	rect := Rect{X: 10, Y: 20, Width: 100, Height: 200}
	block := NewVisualBlock(5, "/html/body/div", rect)

	if block.ID != 5 {
		t.Errorf("ID = %d, want 5", block.ID)
	}
	if block.ParentID != -1 {
		t.Errorf("ParentID = %d, want -1 (default)", block.ParentID)
	}
	if block.XPath != "/html/body/div" {
		t.Errorf("XPath = %q, want /html/body/div", block.XPath)
	}
	if block.Rect != rect {
		t.Errorf("Rect = %+v, want %+v", block.Rect, rect)
	}
	if block.DoC != 11 {
		t.Errorf("DoC = %d, want 11 (default)", block.DoC)
	}
	if !block.IsDividable {
		t.Error("IsDividable should be true by default")
	}
	if block.IsVisualBlock {
		t.Error("IsVisualBlock should be false by default")
	}
	if len(block.Children) != 0 {
		t.Errorf("Children = %v, want empty slice", block.Children)
	}
}

func TestVisualBlockAddChild(t *testing.T) {
	parent := NewVisualBlock(1, "/html/body", Rect{})
	child1 := NewVisualBlock(2, "/html/body/div[1]", Rect{})
	child2 := NewVisualBlock(3, "/html/body/div[2]", Rect{})

	parent.AddChild(child1)
	parent.AddChild(child2)

	if len(parent.Children) != 2 {
		t.Errorf("len(Children) = %d, want 2", len(parent.Children))
	}
	if child1.Parent != parent {
		t.Error("child1.Parent should be parent")
	}
	if child1.ParentID != 1 {
		t.Errorf("child1.ParentID = %d, want 1", child1.ParentID)
	}
	if child2.Parent != parent {
		t.Error("child2.Parent should be parent")
	}
}

func TestVisualBlockIsLeafIsRoot(t *testing.T) {
	root := NewVisualBlock(1, "/html", Rect{})
	middle := NewVisualBlock(2, "/html/body", Rect{})
	leaf := NewVisualBlock(3, "/html/body/p", Rect{})

	root.AddChild(middle)
	middle.AddChild(leaf)

	// Root tests
	if !root.IsRoot() {
		t.Error("root.IsRoot() should be true")
	}
	if root.IsLeaf() {
		t.Error("root.IsLeaf() should be false")
	}

	// Middle tests
	if middle.IsRoot() {
		t.Error("middle.IsRoot() should be false")
	}
	if middle.IsLeaf() {
		t.Error("middle.IsLeaf() should be false")
	}

	// Leaf tests
	if leaf.IsRoot() {
		t.Error("leaf.IsRoot() should be false")
	}
	if !leaf.IsLeaf() {
		t.Error("leaf.IsLeaf() should be true")
	}
}

func TestVisualBlockGetArea(t *testing.T) {
	block := NewVisualBlock(1, "/html", Rect{X: 0, Y: 0, Width: 100, Height: 200})
	area := block.GetArea()
	if area != 20000 {
		t.Errorf("GetArea() = %f, want 20000", area)
	}
}

func TestVisualBlockContains(t *testing.T) {
	outer := NewVisualBlock(1, "/html/body", Rect{X: 0, Y: 0, Width: 800, Height: 600})
	inner := NewVisualBlock(2, "/html/body/div", Rect{X: 100, Y: 100, Width: 200, Height: 200})
	separate := NewVisualBlock(3, "/html/body/aside", Rect{X: 900, Y: 0, Width: 200, Height: 200})

	if !outer.Contains(inner) {
		t.Error("outer should contain inner")
	}
	if inner.Contains(outer) {
		t.Error("inner should not contain outer")
	}
	if outer.Contains(separate) {
		t.Error("outer should not contain separate (outside bounds)")
	}
}

func TestVisualBlockToFragment(t *testing.T) {
	block := NewVisualBlock(5, "/html/body/div", Rect{X: 10, Y: 20, Width: 100, Height: 200})
	block.Selector = "#main"
	block.TagName = "div"
	block.DOMHash = "abcd1234"
	block.ContentHash = "efgh5678"
	block.ParentID = 1
	block.DoC = 8
	block.SubtreeSize = 15

	child1 := NewVisualBlock(6, "/html/body/div/p[1]", Rect{})
	child2 := NewVisualBlock(7, "/html/body/div/p[2]", Rect{})
	block.AddChild(child1)
	block.AddChild(child2)

	frag := block.ToFragment()

	if frag.ID != 5 {
		t.Errorf("frag.ID = %d, want 5", frag.ID)
	}
	if frag.XPath != "/html/body/div" {
		t.Errorf("frag.XPath = %q, want /html/body/div", frag.XPath)
	}
	if frag.Selector != "#main" {
		t.Errorf("frag.Selector = %q, want #main", frag.Selector)
	}
	if frag.TagName != "div" {
		t.Errorf("frag.TagName = %q, want div", frag.TagName)
	}
	if frag.DOMHash != "abcd1234" {
		t.Errorf("frag.DOMHash = %q, want abcd1234", frag.DOMHash)
	}
	if frag.ContentHash != "efgh5678" {
		t.Errorf("frag.ContentHash = %q, want efgh5678", frag.ContentHash)
	}
	if frag.ParentID != 1 {
		t.Errorf("frag.ParentID = %d, want 1", frag.ParentID)
	}
	// Influence should be DoC/11 = 8/11 ≈ 0.727
	expectedInfluence := float64(8) / 11.0
	if frag.Influence != expectedInfluence {
		t.Errorf("frag.Influence = %f, want %f", frag.Influence, expectedInfluence)
	}
	if len(frag.ChildIDs) != 2 {
		t.Errorf("len(frag.ChildIDs) = %d, want 2", len(frag.ChildIDs))
	}
	if frag.ChildIDs[0] != 6 || frag.ChildIDs[1] != 7 {
		t.Errorf("frag.ChildIDs = %v, want [6, 7]", frag.ChildIDs)
	}
}

// =============================================================================
// VIPS Utils Tests - Element Classification
// =============================================================================

func TestIsInlineElement(t *testing.T) {
	tests := []struct {
		tagName  string
		expected bool
	}{
		{"span", true},
		{"SPAN", true},
		{"em", true},
		{"strong", true},
		{"b", true},
		{"i", true},
		{"img", true},
		{"input", true},
		{"button", true},
		{"label", true},
		{"div", false},
		{"p", false},
		{"section", false},
		{"article", false},
		{"a", false},  // 'a' is special - treated as block for VIPS
		{"br", false}, // 'br' is line break
		{"table", false},
		{"ul", false},
		{"li", false},
	}

	for _, tt := range tests {
		t.Run(tt.tagName, func(t *testing.T) {
			result := IsInlineElement(tt.tagName)
			if result != tt.expected {
				t.Errorf("IsInlineElement(%q) = %v, want %v", tt.tagName, result, tt.expected)
			}
		})
	}
}

func TestIsSemanticElement(t *testing.T) {
	tests := []struct {
		tagName  string
		expected bool
	}{
		{"article", true},
		{"ARTICLE", true},
		{"section", true},
		{"header", true},
		{"footer", true},
		{"nav", true},
		{"aside", true},
		{"main", true},
		{"div", false},
		{"span", false},
		{"p", false},
		{"table", false},
	}

	for _, tt := range tests {
		t.Run(tt.tagName, func(t *testing.T) {
			result := IsSemanticElement(tt.tagName)
			if result != tt.expected {
				t.Errorf("IsSemanticElement(%q) = %v, want %v", tt.tagName, result, tt.expected)
			}
		})
	}
}

func TestIsTextNode(t *testing.T) {
	tests := []struct {
		tagName  string
		expected bool
	}{
		{"#text", true},
		{"text", true},
		{"TEXT", true},
		{"#TEXT", true},
		{"div", false},
		{"span", false},
		{"p", false},
	}

	for _, tt := range tests {
		t.Run(tt.tagName, func(t *testing.T) {
			result := IsTextNode(tt.tagName)
			if result != tt.expected {
				t.Errorf("IsTextNode(%q) = %v, want %v", tt.tagName, result, tt.expected)
			}
		})
	}
}

func TestIsTableElement(t *testing.T) {
	tests := []struct {
		tagName  string
		expected bool
	}{
		{"table", true},
		{"TABLE", true},
		{"tr", true},
		{"td", true},
		{"th", true},
		{"thead", true},
		{"tbody", true},
		{"tfoot", true},
		{"div", false},
		{"span", false},
		{"ul", false},
	}

	for _, tt := range tests {
		t.Run(tt.tagName, func(t *testing.T) {
			result := IsTableElement(tt.tagName)
			if result != tt.expected {
				t.Errorf("IsTableElement(%q) = %v, want %v", tt.tagName, result, tt.expected)
			}
		})
	}
}

func TestIsFormElement(t *testing.T) {
	tests := []struct {
		tagName  string
		expected bool
	}{
		{"form", true},
		{"FORM", true},
		{"input", true},
		{"select", true},
		{"textarea", true},
		{"button", true},
		{"label", true},
		{"div", false},
		{"span", false},
		{"p", false},
	}

	for _, tt := range tests {
		t.Run(tt.tagName, func(t *testing.T) {
			result := IsFormElement(tt.tagName)
			if result != tt.expected {
				t.Errorf("IsFormElement(%q) = %v, want %v", tt.tagName, result, tt.expected)
			}
		})
	}
}

// =============================================================================
// RectInfo Tests
// =============================================================================

func TestRectInfoToRect(t *testing.T) {
	ri := RectInfo{X: 10, Y: 20, Width: 100, Height: 200}
	rect := ri.ToRect()

	if rect.X != 10 {
		t.Errorf("rect.X = %f, want 10", rect.X)
	}
	if rect.Y != 20 {
		t.Errorf("rect.Y = %f, want 20", rect.Y)
	}
	if rect.Width != 100 {
		t.Errorf("rect.Width = %f, want 100", rect.Width)
	}
	if rect.Height != 200 {
		t.Errorf("rect.Height = %f, want 200", rect.Height)
	}
}

func TestRectInfoGetArea(t *testing.T) {
	ri := RectInfo{X: 10, Y: 20, Width: 100, Height: 200}
	area := ri.GetArea()
	if area != 20000 {
		t.Errorf("GetArea() = %f, want 20000", area)
	}
}

// =============================================================================
// DoC Calculation Tests
// =============================================================================

func TestCalculateDoC(t *testing.T) {
	tests := []struct {
		name        string
		info        *VipsNodeInfo
		ruleApplied int
		minDoC      int
		maxDoC      int
	}{
		{
			name: "semantic element gets higher DoC",
			info: &VipsNodeInfo{
				TagName:    "article",
				ChildCount: 2,
			},
			ruleApplied: 0,
			minDoC:      6,
			maxDoC:      11,
		},
		{
			name: "single child increases DoC",
			info: &VipsNodeInfo{
				TagName:    "div",
				ChildCount: 1,
			},
			ruleApplied: 0,
			minDoC:      5,
			maxDoC:      11,
		},
		{
			name: "many children decreases DoC",
			info: &VipsNodeInfo{
				TagName:    "div",
				ChildCount: 15,
			},
			ruleApplied: 0,
			minDoC:      1,
			maxDoC:      5,
		},
		{
			name: "text-only content increases DoC",
			info: &VipsNodeInfo{
				TagName:     "p",
				HasOnlyText: true,
				ChildCount:  0,
			},
			ruleApplied: 0,
			minDoC:      6,
			maxDoC:      11,
		},
		{
			name: "table element",
			info: &VipsNodeInfo{
				TagName:    "table",
				ChildCount: 5,
			},
			ruleApplied: 0,
			minDoC:      7,
			maxDoC:      7,
		},
		{
			name: "form element",
			info: &VipsNodeInfo{
				TagName:    "form",
				ChildCount: 5,
			},
			ruleApplied: 0,
			minDoC:      8,
			maxDoC:      8,
		},
		{
			name: "rule 4 with bold",
			info: &VipsNodeInfo{
				TagName:    "div",
				FontWeight: "bold",
				ChildCount: 2,
			},
			ruleApplied: 4,
			minDoC:      10,
			maxDoC:      10,
		},
		{
			name: "rule 4 without bold",
			info: &VipsNodeInfo{
				TagName:    "div",
				FontWeight: "normal",
				ChildCount: 2,
			},
			ruleApplied: 4,
			minDoC:      9,
			maxDoC:      9,
		},
		{
			name: "rule 7 (background color)",
			info: &VipsNodeInfo{
				TagName:    "div",
				ChildCount: 2,
			},
			ruleApplied: 7,
			minDoC:      7,
			maxDoC:      7,
		},
		{
			name: "rule 9 with anchor",
			info: &VipsNodeInfo{
				TagName:    "a",
				ChildCount: 1,
			},
			ruleApplied: 9,
			minDoC:      11,
			maxDoC:      11,
		},
		{
			name: "rule 12 with li",
			info: &VipsNodeInfo{
				TagName:    "li",
				ChildCount: 2,
			},
			ruleApplied: 12,
			minDoC:      8,
			maxDoC:      8,
		},
		{
			name: "rule 12 with other",
			info: &VipsNodeInfo{
				TagName:    "div",
				ChildCount: 2,
			},
			ruleApplied: 12,
			minDoC:      7,
			maxDoC:      7,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := CalculateDoC(tt.info, tt.ruleApplied)
			if doc < tt.minDoC || doc > tt.maxDoC {
				t.Errorf("CalculateDoC() = %d, want between %d and %d", doc, tt.minDoC, tt.maxDoC)
			}
		})
	}
}

// =============================================================================
// =============================================================================

func TestIterationThresholds(t *testing.T) {
	tests := []struct {
		numIterations int
		expectedLen   int
		checkFirst    SizeThreshold
		checkLast     SizeThreshold
	}{
		{
			numIterations: 10,
			expectedLen:   10,
			checkFirst:    SizeThreshold{Width: 350, Height: 350}, // (10-5)*50+100 = 350
			checkLast:     SizeThreshold{Width: 1, Height: 1},
		},
		{
			numIterations: 5,
			expectedLen:   5,
			checkFirst:    SizeThreshold{Width: 100, Height: 100}, // Min 100
			checkLast:     SizeThreshold{Width: 1, Height: 1},
		},
		{
			numIterations: 1,
			expectedLen:   1,
			checkFirst:    SizeThreshold{Width: 1, Height: 1},
			checkLast:     SizeThreshold{Width: 1, Height: 1},
		},
	}

	for _, tt := range tests {
		t.Run("iterations="+string(rune('0'+tt.numIterations)), func(t *testing.T) {
			thresholds := IterationThresholds(tt.numIterations)

			if len(thresholds) != tt.expectedLen {
				t.Errorf("len(thresholds) = %d, want %d", len(thresholds), tt.expectedLen)
			}

			// Check first threshold
			if thresholds[0] != tt.checkFirst {
				t.Errorf("thresholds[0] = %+v, want %+v", thresholds[0], tt.checkFirst)
			}

			// Check last threshold (should always be 1x1)
			if thresholds[len(thresholds)-1] != tt.checkLast {
				t.Errorf("thresholds[last] = %+v, want %+v", thresholds[len(thresholds)-1], tt.checkLast)
			}
		})
	}
}

func TestIterationThresholdsDecreasing(t *testing.T) {
	thresholds := IterationThresholds(10)

	// Verify thresholds are generally decreasing
	for i := 1; i < len(thresholds); i++ {
		prev := thresholds[i-1]
		curr := thresholds[i]

		// Each threshold should be <= previous
		if curr.Width > prev.Width || curr.Height > prev.Height {
			t.Errorf("threshold[%d] = %+v should be <= threshold[%d] = %+v", i, curr, i-1, prev)
		}
	}
}

// =============================================================================
// Separator Tests
// =============================================================================

func TestNewHorizontalSeparator(t *testing.T) {
	sep := NewHorizontalSeparator(10, 100, 500)

	if !sep.IsHorizontal {
		t.Error("IsHorizontal should be true")
	}
	if sep.IsVertical {
		t.Error("IsVertical should be false")
	}
	if sep.StartX != 10 {
		t.Errorf("StartX = %f, want 10", sep.StartX)
	}
	if sep.StartY != 100 {
		t.Errorf("StartY = %f, want 100", sep.StartY)
	}
	if sep.EndX != 500 {
		t.Errorf("EndX = %f, want 500", sep.EndX)
	}
	if sep.EndY != 100 {
		t.Errorf("EndY = %f, want 100 (same as StartY)", sep.EndY)
	}
}

func TestNewVerticalSeparator(t *testing.T) {
	sep := NewVerticalSeparator(200, 50, 400)

	if sep.IsHorizontal {
		t.Error("IsHorizontal should be false")
	}
	if !sep.IsVertical {
		t.Error("IsVertical should be true")
	}
	if sep.StartX != 200 {
		t.Errorf("StartX = %f, want 200", sep.StartX)
	}
	if sep.StartY != 50 {
		t.Errorf("StartY = %f, want 50", sep.StartY)
	}
	if sep.EndX != 200 {
		t.Errorf("EndX = %f, want 200 (same as StartX)", sep.EndX)
	}
	if sep.EndY != 400 {
		t.Errorf("EndY = %f, want 400", sep.EndY)
	}
}

// =============================================================================
// VipsSeparatorDetector Tests
// =============================================================================

func TestNewVipsSeparatorDetector(t *testing.T) {
	detector := NewVipsSeparatorDetector(1200, 800)

	if detector.pageWidth != 1200 {
		t.Errorf("pageWidth = %d, want 1200", detector.pageWidth)
	}
	if detector.pageHeight != 800 {
		t.Errorf("pageHeight = %d, want 800", detector.pageHeight)
	}
	if len(detector.horizontalSeparators) != 0 {
		t.Error("horizontalSeparators should be empty initially")
	}
	if len(detector.verticalSeparators) != 0 {
		t.Error("verticalSeparators should be empty initially")
	}
}

func TestVipsSeparatorDetectorNormalize(t *testing.T) {
	detector := NewVipsSeparatorDetector(800, 600)

	// Create blocks with varying gaps
	block1 := NewVisualBlock(1, "/div[1]", Rect{X: 0, Y: 0, Width: 800, Height: 100})
	block2 := NewVisualBlock(2, "/div[2]", Rect{X: 0, Y: 150, Width: 800, Height: 100}) // 50px gap
	block3 := NewVisualBlock(3, "/div[3]", Rect{X: 0, Y: 350, Width: 800, Height: 100}) // 100px gap

	blocks := []*VisualBlock{block1, block2, block3}
	detector.DetectSeparators(blocks)
	detector.NormalizeSeparatorWeights()

	allSeps := detector.GetAllSeparators()
	if len(allSeps) == 0 {
		return // No separators to check
	}

	// After normalization, weights should be between 0 and 1
	for _, sep := range allSeps {
		if sep.Weight < 0 || sep.Weight > 1 {
			t.Errorf("normalized weight %f should be between 0 and 1", sep.Weight)
		}
	}
}

// =============================================================================
// VisualStructureConstructor Tests
// =============================================================================

func TestNewVisualStructureConstructor(t *testing.T) {
	constructor := NewVisualStructureConstructor(8)

	if constructor.pDoC != 8 {
		t.Errorf("pDoC = %d, want 8", constructor.pDoC)
	}
	if len(constructor.separators) != 0 {
		t.Error("separators should be empty initially")
	}
}

func TestVisualStructureConstructorSetPageSize(t *testing.T) {
	constructor := NewVisualStructureConstructor(11)
	constructor.SetPageSize(1200, 800)

	if constructor.pageWidth != 1200 {
		t.Errorf("pageWidth = %d, want 1200", constructor.pageWidth)
	}
	if constructor.pageHeight != 800 {
		t.Errorf("pageHeight = %d, want 800", constructor.pageHeight)
	}
}

func TestVisualStructureConstructorConstruct(t *testing.T) {
	constructor := NewVisualStructureConstructor(11)
	constructor.SetPageSize(800, 600)

	// Create a simple hierarchy
	root := NewVisualBlock(0, "/html/body", Rect{X: 0, Y: 0, Width: 800, Height: 600})
	root.IsVisualBlock = true

	child1 := NewVisualBlock(1, "/html/body/div[1]", Rect{X: 0, Y: 0, Width: 400, Height: 300})
	child1.IsVisualBlock = true

	child2 := NewVisualBlock(2, "/html/body/div[2]", Rect{X: 400, Y: 0, Width: 400, Height: 300})
	child2.IsVisualBlock = true

	root.AddChild(child1)
	root.AddChild(child2)

	constructor.SetVipsBlocks(root)
	structure := constructor.ConstructVisualStructure()

	if structure == nil {
		t.Fatal("ConstructVisualStructure() returned nil")
	}
	if structure.PageWidth != 800 {
		t.Errorf("PageWidth = %d, want 800", structure.PageWidth)
	}
	if structure.PageHeight != 600 {
		t.Errorf("PageHeight = %d, want 600", structure.PageHeight)
	}
	if structure.PDoC != 11 {
		t.Errorf("PDoC = %d, want 11", structure.PDoC)
	}
	if len(structure.Blocks) == 0 {
		t.Error("Blocks should not be empty")
	}
}

func TestVisualStructureConstructorExportToFragments(t *testing.T) {
	constructor := NewVisualStructureConstructor(11)
	constructor.SetPageSize(800, 600)

	root := NewVisualBlock(0, "/html/body", Rect{X: 0, Y: 0, Width: 800, Height: 600})
	root.IsVisualBlock = true
	root.DOMHash = "root-hash"

	child := NewVisualBlock(1, "/html/body/div", Rect{X: 100, Y: 100, Width: 200, Height: 200})
	child.IsVisualBlock = true
	child.DOMHash = "child-hash"

	root.AddChild(child)

	constructor.SetVipsBlocks(root)
	constructor.ConstructVisualStructure()

	fragments := constructor.ExportToFragments()

	if len(fragments) == 0 {
		t.Fatal("ExportToFragments() returned empty slice")
	}

	// Verify fragments have proper IDs
	for _, frag := range fragments {
		if frag.XPath == "" {
			t.Error("fragment XPath should not be empty")
		}
	}
}

// =============================================================================
// VIPS Main Class Tests
// =============================================================================

func TestNewVIPS(t *testing.T) {
	vips := NewVIPS()

	if vips.pDoC != 11 {
		t.Errorf("pDoC = %d, want 11 (default)", vips.pDoC)
	}
	if vips.numIterations != 10 {
		t.Errorf("numIterations = %d, want 10 (default)", vips.numIterations)
	}
	if vips.minWidth != 10 {
		t.Errorf("minWidth = %f, want 10 (default)", vips.minWidth)
	}
	if vips.minHeight != 10 {
		t.Errorf("minHeight = %f, want 10 (default)", vips.minHeight)
	}
}

func TestVIPSWithPDoC(t *testing.T) {
	tests := []struct {
		input    int
		expected int
	}{
		{5, 5},
		{1, 1},
		{11, 11},
		{0, 1},   // Clamped to min
		{-5, 1},  // Clamped to min
		{15, 11}, // Clamped to max
	}

	for _, tt := range tests {
		vips := NewVIPS().WithPDoC(tt.input)
		if vips.pDoC != tt.expected {
			t.Errorf("WithPDoC(%d): pDoC = %d, want %d", tt.input, vips.pDoC, tt.expected)
		}
	}
}

func TestVIPSWithIterations(t *testing.T) {
	tests := []struct {
		input    int
		expected int
	}{
		{5, 5},
		{10, 10},
		{1, 1},
		{20, 20},
		{0, 1},   // Clamped to min
		{-1, 1},  // Clamped to min
		{25, 20}, // Clamped to max
	}

	for _, tt := range tests {
		vips := NewVIPS().WithIterations(tt.input)
		if vips.numIterations != tt.expected {
			t.Errorf("WithIterations(%d): numIterations = %d, want %d", tt.input, vips.numIterations, tt.expected)
		}
	}
}
