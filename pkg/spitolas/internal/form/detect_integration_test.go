//go:build integration

package form

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/action"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/browser"
	"github.com/vigolium/vigolium/pkg/spitolas/internal/config"
)

// setupDetectTestServer creates a test server for detection tests.
func setupDetectTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.FileServer(http.Dir("testdata")))
}

// setupDetectBrowser creates a browser for detection tests.
func setupDetectBrowser(t *testing.T, serverURL string) *browser.Browser {
	t.Helper()
	cfg, err := config.New(serverURL)
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}
	cfg.Headless = true

	b, err := browser.New(cfg)
	if err != nil {
		t.Fatalf("Failed to create browser: %v", err)
	}

	t.Cleanup(func() {
		b.Close()
	})

	return b
}

// TestHandlerDetectForms tests Handler's form detection.
func TestHandlerDetectForms(t *testing.T) {
	server := setupDetectTestServer(t)
	defer server.Close()

	cfg, _ := config.New(server.URL)
	cfg.Headless = true

	b := setupDetectBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("NewPage() failed: %v", err)
	}

	if err := page.Navigate(server.URL + "/form_test.html"); err != nil {
		t.Fatalf("Navigate() failed: %v", err)
	}

	handler := NewHandler(cfg)
	forms, err := handler.DetectForms(page)
	if err != nil {
		t.Fatalf("DetectForms() failed: %v", err)
	}

	// form_test.html has exactly 1 form
	expectedForms := 1
	if len(forms) != expectedForms {
		t.Errorf("Expected %d form, got %d", expectedForms, len(forms))
	}

	if len(forms) > 0 {
		form := forms[0]

		// Verify form has action
		if form.Action == "" {
			t.Error("Expected form to have action")
		}

		// Verify form has method
		if form.Method == "" {
			t.Error("Expected form to have method")
		}

		// Form should have many inputs (excluding standalone)
		// Form has: text(3 - name, disabled, readonly), email(1), password(1), number(1), tel(1), url(1), search(1),
		// textarea(1), hidden(1), checkbox(2), radio(5), select(2),
		// date(1), time(1), color(1), range(1), file(4) = 28 inputs
		expectedInputs := 28
		if len(form.Inputs) != expectedInputs {
			t.Errorf("Expected %d form inputs, got %d", expectedInputs, len(form.Inputs))
		}
	}
}

// TestHandlerDetectInputs tests Handler's input detection.
func TestHandlerDetectInputs(t *testing.T) {
	server := setupDetectTestServer(t)
	defer server.Close()

	cfg, _ := config.New(server.URL)
	cfg.Headless = true

	b := setupDetectBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("NewPage() failed: %v", err)
	}

	if err := page.Navigate(server.URL + "/form_test.html"); err != nil {
		t.Fatalf("Navigate() failed: %v", err)
	}

	handler := NewHandler(cfg)
	inputs, err := handler.DetectInputs(page)
	if err != nil {
		t.Fatalf("DetectInputs() failed: %v", err)
	}

	// form_test.html has exactly 29 total inputs (28 in form + 1 standalone)
	expectedInputs := 29
	if len(inputs) != expectedInputs {
		t.Errorf("Expected %d inputs, got %d", expectedInputs, len(inputs))
	}
}

// TestHandlerDetectInputTypes tests correct input type detection.
func TestHandlerDetectInputTypes(t *testing.T) {
	server := setupDetectTestServer(t)
	defer server.Close()

	cfg, _ := config.New(server.URL)
	cfg.Headless = true

	b := setupDetectBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("NewPage() failed: %v", err)
	}

	if err := page.Navigate(server.URL + "/form_test.html"); err != nil {
		t.Fatalf("Navigate() failed: %v", err)
	}

	handler := NewHandler(cfg)
	inputs, err := handler.DetectInputs(page)
	if err != nil {
		t.Fatalf("DetectInputs() failed: %v", err)
	}

	// Count input types
	typeCounts := make(map[action.InputType]int)
	for _, input := range inputs {
		typeCounts[input.FormInput.Type]++
	}

	// Verify expected counts for each type
	expectedCounts := map[action.InputType]int{
		action.InputTypeText:     4, // name, disabled_field, readonly_field, standalone
		action.InputTypeEmail:    1,
		action.InputTypePassword: 1,
		action.InputTypeNumber:   1,
		action.InputTypeTel:      1,
		action.InputTypeURL:      1,
		action.InputTypeSearch:   1,
		action.InputTypeTextarea: 1,
		action.InputTypeHidden:   1,
		action.InputTypeCheckbox: 2,
		action.InputTypeRadio:    5,
		action.InputTypeSelect:   2,
		action.InputTypeDate:     1,
		action.InputTypeTime:     1,
		action.InputTypeColor:    1,
		action.InputTypeRange:    1,
	}

	for inputType, expectedCount := range expectedCounts {
		if typeCounts[inputType] != expectedCount {
			t.Errorf("Expected %d %s inputs, got %d", expectedCount, inputType, typeCounts[inputType])
		}
	}
}

// TestHandlerDetectInputAttributes tests attribute detection.
func TestHandlerDetectInputAttributes(t *testing.T) {
	server := setupDetectTestServer(t)
	defer server.Close()

	cfg, _ := config.New(server.URL)
	cfg.Headless = true

	b := setupDetectBrowser(t, server.URL)
	page, err := b.NewPage()
	if err != nil {
		t.Fatalf("NewPage() failed: %v", err)
	}

	if err := page.Navigate(server.URL + "/form_test.html"); err != nil {
		t.Fatalf("Navigate() failed: %v", err)
	}

	handler := NewHandler(cfg)
	inputs, err := handler.DetectInputs(page)
	if err != nil {
		t.Fatalf("DetectInputs() failed: %v", err)
	}

	// Find specific inputs and verify attributes
	var disabledInput, readonlyInput *DetectedInput
	for _, input := range inputs {
		if input.ID == "disabled_field" {
			disabledInput = input
		}
		if input.ID == "readonly_field" {
			readonlyInput = input
		}
	}

	if disabledInput == nil {
		t.Fatal("Expected to find disabled_field input")
	}
	if !disabledInput.Disabled {
		t.Error("Expected disabled_field to have Disabled=true")
	}

	if readonlyInput == nil {
		t.Fatal("Expected to find readonly_field input")
	}
	if !readonlyInput.ReadOnly {
		t.Error("Expected readonly_field to have ReadOnly=true")
	}
}
