package browser

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
)

// Element wraps rod.Element with additional functionality.
type Element struct {
	rodElem *rod.Element
	page    *Page

	// XPath cache (M1 performance improvement)
	cachedXPath    string
	cachedSelector string
	xpathCached    bool
	selectorCached bool
}

// boundedElem returns the rod element capped at ElementTimeout for a one-shot CDP
// call (DOM read/write, Runtime eval on the element), so it can't hang forever on
// a wedged/unresponsive renderer. Mirrors the explicit caps on Click/Hover/etc.
//
// Do NOT use it for ops that RETURN a reusable rod element/page (e.g. Parent):
// the returned object would inherit this short timeout context and expire
// mid-use. Those take e.rodElem raw and re-adopt the result (see Page.adopt).
func (e *Element) boundedElem() *rod.Element {
	return e.rodElem.Timeout(firstPositiveDuration(e.page.config.ElementTimeout, 5*time.Second))
}

// repaintOp runs a rod element op that can block on a repaint, bounded by the
// element's (crawl-bound) context and ElementTimeout.
//
// rod's scroll-into-view (reached from Click, Hover, Focus, Input, Select,
// SelectAllText, WaitInteractable and ScrollIntoView) calls
// Page.WaitRepaint, which awaits requestAnimationFrame on rod's root page
// handle. That handle carries the tab's own long-lived context, not the
// element's or the crawl's, so neither Timeout nor cancellation reaches it: on a
// tab that stops rendering, the op blocks until the tab closes.
func (e *Element) repaintOp(op string, fn func(*rod.Element) error) error {
	defer e.page.touched()
	return runRepaintBounded(e.rodElem.GetContext(),
		firstPositiveDuration(e.page.config.ElementTimeout, 5*time.Second), op, e.rodElem, fn)
}

// runRepaintBounded runs fn on a clone of el bound to ctx and capped at
// timeout. It returns when fn does, or when that bound ends, whichever comes
// first. In the second case fn is abandoned in its goroutine; its bound context
// is already done, so once the repaint arrives fn's next CDP call fails rather
// than clicking late. The goroutine itself ends when the tab closes.
func runRepaintBounded(ctx context.Context, timeout time.Duration, op string, el *rod.Element, fn func(*rod.Element) error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	opCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	bound := el.Context(opCtx)
	done := make(chan error, 1)
	go func() {
		done <- safeRod(op, func() error { return fn(bound) })
	}()
	select {
	case err := <-done:
		return err
	case <-opCtx.Done():
		return fmt.Errorf("%s: no repaint or response before the bound ended: %w", op, opCtx.Err())
	}
}

// Click clicks the element with fresh timeout. The per-operation timeout only
// bounds this call because the element was adopted onto the crawl context first
// — see Page.adopt. It waits for a repaint, so it runs through repaintOp.
func (e *Element) Click() error {
	return e.repaintOp("Click", func(el *rod.Element) error {
		return el.Click(proto.InputMouseButtonLeft, 1)
	})
}

// DoubleClick double-clicks the element with fresh timeout.
func (e *Element) DoubleClick() error {
	return e.repaintOp("DoubleClick", func(el *rod.Element) error {
		return el.Click(proto.InputMouseButtonLeft, 2)
	})
}

// RightClick right-clicks the element with fresh timeout.
func (e *Element) RightClick() error {
	return e.repaintOp("RightClick", func(el *rod.Element) error {
		return el.Click(proto.InputMouseButtonRight, 1)
	})
}

// Hover hovers over the element with fresh timeout.
func (e *Element) Hover() error {
	return e.repaintOp("Hover", (*rod.Element).Hover)
}

// Focus focuses the element.
func (e *Element) Focus() error {
	return e.repaintOp("Focus", (*rod.Element).Focus)
}

// Input types text into the element.
func (e *Element) Input(text string) error {
	return e.repaintOp("Input", func(el *rod.Element) error { return el.Input(text) })
}

// Clear clears the element value.
func (e *Element) Clear() error {
	defer e.page.touched()
	return e.repaintOp("Clear", (*rod.Element).SelectAllText)
}

// SelectAllText selects all text in the element.
func (e *Element) SelectAllText() error {
	return e.repaintOp("SelectAllText", (*rod.Element).SelectAllText)
}

// Select selects options in a select element.
func (e *Element) Select(values []string) error {
	return e.repaintOp("Select", func(el *rod.Element) error {
		return el.Select(values, true, rod.SelectorTypeText)
	})
}

// SetFiles sets files for a file input element.
func (e *Element) SetFiles(paths []string) error {
	defer e.page.touched()
	return e.boundedElem().SetFiles(paths)
}

// Text returns the text content of the element.
func (e *Element) Text() (string, error) {
	return e.boundedElem().Text()
}

// HTML returns the outer HTML of the element.
func (e *Element) HTML() (string, error) {
	return e.boundedElem().HTML()
}

// Attribute returns an attribute value.
func (e *Element) Attribute(name string) (string, error) {
	val, err := e.boundedElem().Attribute(name)
	if err != nil {
		return "", err
	}
	if val == nil {
		return "", nil
	}
	return *val, nil
}

// Property returns a property value.
func (e *Element) Property(name string) (interface{}, error) {
	result, err := e.boundedElem().Property(name)
	if err != nil {
		return nil, err
	}
	return result.Val(), nil
}

// TagName returns the tag name.
func (e *Element) TagName() (string, error) {
	result, err := e.boundedElem().Eval(`() => this.tagName`)
	if err != nil {
		return "", err
	}
	tag := strings.ToLower(result.Value.Str())
	// Handle rod's "<nil>" string for undefined values (per CLAUDE.md)
	if tag == "<nil>" || tag == "" {
		return "", nil
	}
	return tag, nil
}

// IsVisible returns true if the element is visible.
func (e *Element) IsVisible() bool {
	visible, err := e.boundedElem().Visible()
	if err != nil {
		return false
	}
	return visible
}

// IsInteractable checks if element can be interacted with.
func (e *Element) IsInteractable() bool {
	_, err := e.boundedElem().Interactable()
	return err == nil
}

// WaitVisible waits for the element to be visible with safe timeout.
// Uses config.ElementTimeout to prevent infinite waits.
func (e *Element) WaitVisible() error {
	return e.rodElem.Timeout(e.page.config.ElementTimeout).WaitVisible()
}

// WaitEnabled waits for the element to be enabled with safe timeout.
// Uses config.ElementTimeout to prevent infinite waits.
func (e *Element) WaitEnabled() error {
	return e.rodElem.Timeout(e.page.config.ElementTimeout).WaitEnabled()
}

// WaitInteractable waits for the element to be interactable with safe timeout.
// Uses config.ElementTimeout to prevent infinite waits.
func (e *Element) WaitInteractable() error {
	return e.repaintOp("WaitInteractable", func(el *rod.Element) error {
		_, err := el.WaitInteractable()
		return err
	})
}

// ScrollIntoView scrolls the element into view.
func (e *Element) ScrollIntoView() error {
	return e.repaintOp("ScrollIntoView", (*rod.Element).ScrollIntoView)
}

// GetSelector generates a unique CSS selector for the element.
// M1 PERFORMANCE: Selector is cached after first generation.
func (e *Element) GetSelector() (string, error) {
	// Return cached selector if available
	if e.selectorCached {
		return e.cachedSelector, nil
	}

	result, err := e.boundedElem().Eval(`() => {
		const el = this;
		if (el.id) return '#' + el.id;

		const parts = [];
		let current = el;
		while (current && current.nodeType === Node.ELEMENT_NODE) {
			let selector = current.tagName.toLowerCase();
			if (current.id) {
				parts.unshift('#' + current.id);
				break;
			}
			if (current.className) {
				const classes = current.className.split(/\s+/).filter(c => c && !c.includes(':'));
				if (classes.length) {
					selector += '.' + classes.slice(0, 2).join('.');
				}
			}
			let sibling = current;
			let nth = 1;
			while (sibling = sibling.previousElementSibling) {
				if (sibling.tagName === current.tagName) nth++;
			}
			if (nth > 1) selector += ':nth-of-type(' + nth + ')';
			parts.unshift(selector);
			current = current.parentElement;
		}
		return parts.join(' > ');
	}`)
	if err != nil {
		return "", err
	}
	sel := result.Value.Str()
	// Handle rod's "<nil>" string for undefined values (per CLAUDE.md)
	if sel == "<nil>" {
		return "", nil
	}

	// Cache the result
	e.cachedSelector = sel
	e.selectorCached = true

	return sel, nil
}

// GetXPath returns the absolute XPath of the element.
// CRITICAL FIX: Returns absolute XPath starting from /html for reliable identification.
// M1 PERFORMANCE: XPath is cached after first generation.
func (e *Element) GetXPath() (string, error) {
	// Return cached XPath if available
	if e.xpathCached {
		return e.cachedXPath, nil
	}

	result, err := e.boundedElem().Eval(`() => {
		const el = this;
		const parts = [];
		let current = el;
		while (current && current.nodeType === Node.ELEMENT_NODE) {
			let idx = 1;
			let sibling = current.previousElementSibling;
			while (sibling) {
				if (sibling.tagName === current.tagName) idx++;
				sibling = sibling.previousElementSibling;
			}
			parts.unshift(current.tagName.toLowerCase() + '[' + idx + ']');
			current = current.parentElement;
		}
		// Return absolute XPath starting with /
		return '/' + parts.join('/');
	}`)
	if err != nil {
		return "", err
	}
	xpath := result.Value.Str()
	// Handle rod's "<nil>" string for undefined values (per CLAUDE.md)
	if xpath == "<nil>" {
		return "", nil
	}

	// Cache the result
	e.cachedXPath = xpath
	e.xpathCached = true

	return xpath, nil
}

// ClearCache clears the cached XPath and selector.
func (e *Element) ClearCache() {
	e.cachedXPath = ""
	e.cachedSelector = ""
	e.xpathCached = false
	e.selectorCached = false
}

// Matches checks if element matches a CSS selector.
func (e *Element) Matches(selector string) bool {
	result, err := e.boundedElem().Eval(`(selector) => this.matches(selector)`, selector)
	if err != nil {
		return false
	}
	return result.Value.Bool()
}

// Eval evaluates JavaScript on the element without returning the result.
func (e *Element) Eval(script string) error {
	defer e.page.touched()
	_, err := e.boundedElem().Eval(script)
	return err
}

// EvalWithResult evaluates JavaScript on the element and returns the result.
func (e *Element) EvalWithResult(script string) (interface{}, error) {
	defer e.page.touched()
	result, err := e.boundedElem().Eval(script)
	if err != nil {
		return nil, err
	}
	return result.Value.Val(), nil
}

// Page returns the parent page.
func (e *Element) Page() *Page {
	return e.page
}

// RodElement returns the underlying rod.Element (for advanced usage).
func (e *Element) RodElement() *rod.Element {
	return e.rodElem
}

// BoundingBox returns the element's bounding box.
func (e *Element) BoundingBox() (*Box, error) {
	shape, err := e.boundedElem().Shape()
	if err != nil {
		return nil, err
	}
	box := shape.Box()
	return &Box{
		X:      box.X,
		Y:      box.Y,
		Width:  box.Width,
		Height: box.Height,
	}, nil
}

// Box represents a bounding box.
type Box struct {
	X      float64
	Y      float64
	Width  float64
	Height float64
}

// Parent returns the parent element. Intentionally uses the raw e.rodElem (not
// boundedElem), and re-adopts the result rather than letting it inherit e's own
// context: an ancestor walk that inherited a lookup deadline is exactly how
// exclusion checks go quiet partway through a candidate list. See Page.adopt.
func (e *Element) Parent() (*Element, error) {
	rodElem, err := e.rodElem.Parent()
	if err != nil {
		return nil, err
	}
	return e.page.adopt(rodElem), nil
}

// Children returns child elements with safe timeout.
// Uses config.ElementTimeout to prevent infinite waits.
func (e *Element) Children() ([]*Element, error) {
	// Use rod's Elements method to get children via CSS selector with timeout
	rodChildren, err := e.rodElem.Timeout(e.page.config.ElementTimeout).Elements(":scope > *")
	if err != nil {
		return nil, err
	}

	children := make([]*Element, 0, len(rodChildren))
	for _, rodChild := range rodChildren {
		children = append(children, e.page.adopt(rodChild))
	}

	return children, nil
}

// HasClass checks if element has a CSS class.
func (e *Element) HasClass(className string) bool {
	result, err := e.boundedElem().Eval(`(cls) => this.classList.contains(cls)`, className)
	if err != nil {
		return false
	}
	return result.Value.Bool()
}

// GetClasses returns all CSS classes.
func (e *Element) GetClasses() ([]string, error) {
	result, err := e.boundedElem().Eval(`() => Array.from(this.classList)`)
	if err != nil {
		return nil, err
	}

	arr := result.Value.Arr()
	classes := make([]string, len(arr))
	for i, v := range arr {
		classes[i] = v.Str()
	}
	return classes, nil
}

// GetAllAttributes returns all attributes as a sorted string.
// which is used in CandidateElement.getUniqueString() for ClickOnce detection.
// Returns empty string if element has no attributes or on error.
func (e *Element) GetAllAttributes() string {
	result, err := e.boundedElem().Eval(`() => {
		const el = this;
		const attrs = [];
		for (let i = 0; i < el.attributes.length; i++) {
			const attr = el.attributes[i];
			// Include all attributes (id, class, value, name, etc.)
			attrs.push(attr.name + '=' + attr.value);
		}
		// Sort for consistent ordering
		attrs.sort();
		return attrs.join(' ');
	}`)
	if err != nil {
		return ""
	}
	attrStr := result.Value.Str()
	// Handle rod's "<nil>" string for undefined values (per CLAUDE.md)
	if attrStr == "<nil>" {
		return ""
	}
	return attrStr
}
