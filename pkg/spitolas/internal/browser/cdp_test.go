//go:build integration

package browser

import (
	"testing"
	"time"
)

// TestCDPGetEventListeners tests getting event listeners for an element.
func TestCDPGetEventListeners(t *testing.T) {
	server := setupTestServer(t)
	defer server.Close()

	b := setupBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("NewPage() failed: %v", err)
	}

	// Navigate to page with JavaScript event handlers
	if err := page.Navigate(server.URL + "/index.html"); err != nil {
		t.Fatalf("Navigate() failed: %v", err)
	}

	// Wait for JavaScript to load
	time.Sleep(1 * time.Second)

	// Get event listeners for an anchor element
	listeners, err := page.GetEventListeners("a")
	if err != nil {
		t.Fatalf("GetEventListeners() failed: %v", err)
	}

	// index.html has click handlers on anchor elements
	if listeners == nil {
		t.Fatal("Expected listeners map, got nil")
	}

	// Verify click event exists in listeners
	clickListeners, hasClick := listeners["click"]
	if !hasClick {
		t.Error("Expected 'click' event listener on anchor element")
	}

	// Verify click listeners is an array with at least 1 handler
	if arr, ok := clickListeners.([]interface{}); ok {
		if len(arr) < 1 {
			t.Errorf("Expected at least 1 click listener, got %d", len(arr))
		}
	}
}

// TestCDPEnableNetwork tests enabling network domain.
func TestCDPEnableNetwork(t *testing.T) {
	server := setupTestServer(t)
	defer server.Close()

	b := setupBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("NewPage() failed: %v", err)
	}

	// Enable network domain
	if err := page.EnableNetwork(); err != nil {
		t.Fatalf("EnableNetwork() failed: %v", err)
	}

	// Navigate after enabling network
	if err := page.Navigate(server.URL + "/simple.html"); err != nil {
		t.Fatalf("Navigate() failed: %v", err)
	}

	// Verify page loaded with exact title
	title, err := page.Title()
	if err != nil {
		t.Fatalf("Title() failed: %v", err)
	}

	if title != "Simple page" {
		t.Errorf("Expected title 'Simple page', got %q", title)
	}
}

// TestCDPSetRequestInterception tests request interception setup.
func TestCDPSetRequestInterception(t *testing.T) {
	server := setupTestServer(t)
	defer server.Close()

	b := setupBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("NewPage() failed: %v", err)
	}

	// Set up request interception for JS and CSS
	patterns := []string{"*.js", "*.css"}
	if err := page.SetRequestInterception(patterns); err != nil {
		t.Fatalf("SetRequestInterception() failed: %v", err)
	}

	// Navigate should still work
	if err := page.Navigate(server.URL + "/simple.html"); err != nil {
		t.Fatalf("Navigate() failed: %v", err)
	}

	// Verify page content loaded correctly
	htmlContent, err := page.HTML()
	if err != nil {
		t.Fatalf("HTML() failed: %v", err)
	}

	if htmlContent == "" {
		t.Error("Page HTML should not be empty after navigation with interception")
	}
}

// TestCDPGetLayoutMetrics tests getting page layout metrics.
func TestCDPGetLayoutMetrics(t *testing.T) {
	server := setupTestServer(t)
	defer server.Close()

	b := setupBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("NewPage() failed: %v", err)
	}

	if err := page.Navigate(server.URL + "/simple.html"); err != nil {
		t.Fatalf("Navigate() failed: %v", err)
	}

	// Get layout metrics
	metrics, err := page.GetLayoutMetrics()
	if err != nil {
		t.Fatalf("GetLayoutMetrics() failed: %v", err)
	}

	// The launcher sets no window size, so the viewport is whatever the
	// installed Chrome defaults to (1280x800 on a stock headless build, the
	// display size on others). Asserting a specific pair here only tracked the
	// browser on whichever machine wrote the test; what the crawler actually
	// depends on is a viewport with real extent to lay elements out in.
	if metrics.ViewportWidth <= 0 {
		t.Errorf("ViewportWidth should be positive, got %f", metrics.ViewportWidth)
	}

	if metrics.ViewportHeight <= 0 {
		t.Errorf("ViewportHeight should be positive, got %f", metrics.ViewportHeight)
	}

	// Content dimensions should be positive
	if metrics.ContentWidth <= 0 {
		t.Errorf("ContentWidth should be positive, got %f", metrics.ContentWidth)
	}

	if metrics.ContentHeight <= 0 {
		t.Errorf("ContentHeight should be positive, got %f", metrics.ContentHeight)
	}
}

// TestCDPGetEventListenersOnClickableElement tests event listeners on iframe page elements.
func TestCDPGetEventListenersOnClickableElement(t *testing.T) {
	server := setupTestServer(t)
	defer server.Close()

	b := setupBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("NewPage() failed: %v", err)
	}

	// Navigate to iframe/index.html which has 3 onclick links
	if err := page.Navigate(server.URL + "/iframe/index.html"); err != nil {
		t.Fatalf("Navigate() failed: %v", err)
	}

	time.Sleep(1 * time.Second)

	// This page has onclick handlers on #top-click-1
	listeners, err := page.GetEventListeners("#top-click-1")
	if err != nil {
		t.Fatalf("GetEventListeners() failed: %v", err)
	}

	// Verify click listener exists
	if listeners == nil {
		t.Fatal("Expected listeners map, got nil")
	}

	clickListeners, hasClick := listeners["click"]
	if !hasClick {
		t.Error("Expected 'click' event listener on #top-click-1")
	}

	// Verify exactly 1 click handler
	if arr, ok := clickListeners.([]interface{}); ok {
		if len(arr) != 1 {
			t.Errorf("Expected exactly 1 click listener, got %d", len(arr))
		}
	}
}

// TestCDPGetLayoutMetricsWithScrolling tests layout metrics stability after scroll.
func TestCDPGetLayoutMetricsWithScrolling(t *testing.T) {
	server := setupTestServer(t)
	defer server.Close()

	b := setupBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("NewPage() failed: %v", err)
	}

	if err := page.Navigate(server.URL + "/index.html"); err != nil {
		t.Fatalf("Navigate() failed: %v", err)
	}

	time.Sleep(500 * time.Millisecond)

	// Get initial metrics
	metrics1, err := page.GetLayoutMetrics()
	if err != nil {
		t.Fatalf("GetLayoutMetrics() 1 failed: %v", err)
	}

	// Scroll the page
	_, err = page.Eval("(() => window.scrollTo(0, 100))()")
	if err != nil {
		t.Fatalf("Scroll failed: %v", err)
	}

	time.Sleep(100 * time.Millisecond)

	// Get metrics after scroll
	metrics2, err := page.GetLayoutMetrics()
	if err != nil {
		t.Fatalf("GetLayoutMetrics() 2 failed: %v", err)
	}

	// Viewport size must remain exactly the same after scroll
	if metrics1.ViewportWidth != metrics2.ViewportWidth {
		t.Errorf("ViewportWidth changed after scroll: %f -> %f", metrics1.ViewportWidth, metrics2.ViewportWidth)
	}

	if metrics1.ViewportHeight != metrics2.ViewportHeight {
		t.Errorf("ViewportHeight changed after scroll: %f -> %f", metrics1.ViewportHeight, metrics2.ViewportHeight)
	}

	// Content size must remain exactly the same after scroll
	if metrics1.ContentWidth != metrics2.ContentWidth {
		t.Errorf("ContentWidth changed after scroll: %f -> %f", metrics1.ContentWidth, metrics2.ContentWidth)
	}

	if metrics1.ContentHeight != metrics2.ContentHeight {
		t.Errorf("ContentHeight changed after scroll: %f -> %f", metrics1.ContentHeight, metrics2.ContentHeight)
	}
}
