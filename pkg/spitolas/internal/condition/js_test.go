package condition

import (
	"strings"
	"testing"
)

// TestJSHelperExpressions verifies JavaScript helper expression format.
func TestJSHelperExpressions(t *testing.T) {
	// Verify constant expressions are valid JS
	constants := map[string]string{
		"JSDocumentReady": JSDocumentReady,
		"JSNoLoading":     JSNoLoading,
		"JSNoAjaxPending": JSNoAjaxPending,
		"JSAngularReady":  JSAngularReady,
		"JSReactReady":    JSReactReady,
		"JSVueReady":      JSVueReady,
		"JSjQueryReady":   JSjQueryReady,
	}

	for name, expr := range constants {
		t.Run(name, func(t *testing.T) {
			if expr == "" {
				t.Errorf("%s is empty", name)
			}
			// Basic syntax check - should not be empty and should not have unbalanced quotes
			if strings.Count(expr, "'")%2 != 0 {
				t.Errorf("%s has unbalanced single quotes", name)
			}
		})
	}
}

// TestJSExpressionConstants verifies predefined JS expressions.
func TestJSExpressionConstants(t *testing.T) {
	// Verify expressions are non-empty and syntactically reasonable
	expressions := []struct {
		name  string
		value string
	}{
		{"JSDocumentReady", JSDocumentReady},
		{"JSNoLoading", JSNoLoading},
		{"JSNoAjaxPending", JSNoAjaxPending},
		{"JSAngularReady", JSAngularReady},
		{"JSReactReady", JSReactReady},
		{"JSVueReady", JSVueReady},
		{"JSjQueryReady", JSjQueryReady},
	}

	for _, expr := range expressions {
		t.Run(expr.name, func(t *testing.T) {
			if len(expr.value) == 0 {
				t.Errorf("%s should not be empty", expr.name)
			}

			// Basic balance checks
			opens := strings.Count(expr.value, "(")
			closes := strings.Count(expr.value, ")")
			if opens != closes {
				t.Errorf("%s has unbalanced parentheses: %d opens, %d closes",
					expr.name, opens, closes)
			}

			braceOpens := strings.Count(expr.value, "{")
			braceCloses := strings.Count(expr.value, "}")
			if braceOpens != braceCloses {
				t.Errorf("%s has unbalanced braces: %d opens, %d closes",
					expr.name, braceOpens, braceCloses)
			}
		})
	}
}
