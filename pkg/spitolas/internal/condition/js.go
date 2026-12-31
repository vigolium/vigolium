package condition

import (
	"github.com/vigolium/vigolium/pkg/spitolas/internal/browser"
)

// EvalCondition evaluates a JavaScript expression and returns whether it's truthy.
// The expression is wrapped in try-catch for safety.
func EvalCondition(page *browser.Page, expression string) bool {
	// Wrap expression in try-catch and return boolean
	script := `
		(function() {
			try {
				var result = ` + expression + `;
				return !!result;
			} catch (e) {
				return false;
			}
		})()
	`

	result, err := page.Eval(script)
	if err != nil {
		return false
	}

	// Handle nil result
	if result == nil {
		return false
	}

	// Handle various return types from rod
	switch v := result.(type) {
	case bool:
		return v
	case string:
		// Handle rod's "<nil>" string gotcha and string "true"/"false"
		return v == "true"
	case float64:
		// JavaScript might return 1 or 0
		return v != 0
	case int:
		return v != 0
	default:
		return false
	}
}

// Common JavaScript condition expressions

// JSDocumentReady checks if document.readyState is "complete".
const JSDocumentReady = `document.readyState === 'complete'`

// JSNoLoading checks if there are no loading indicators visible.
const JSNoLoading = `!document.querySelector('.loading, .spinner, [class*="loading"], [class*="spinner"]')`

// JSNoAjaxPending checks if there are no pending XHR/fetch requests (requires instrumentation).
const JSNoAjaxPending = `typeof window.__pendingRequests === 'undefined' || window.__pendingRequests === 0`

// JSAngularReady checks if AngularJS has finished bootstrapping.
const JSAngularReady = `
	(function() {
		if (typeof angular === 'undefined') return true;
		var injector = angular.element(document.body).injector();
		if (!injector) return true;
		var $http = injector.get('$http');
		return $http.pendingRequests.length === 0;
	})()
`

// JSReactReady checks if React has finished rendering (basic heuristic).
const JSReactReady = `
	(function() {
		var reactRoot = document.querySelector('[data-reactroot], #root, #app');
		if (!reactRoot) return true;
		return reactRoot.childNodes.length > 0;
	})()
`

// JSVueReady checks if Vue has finished mounting.
const JSVueReady = `
	(function() {
		var vueRoot = document.querySelector('[data-v-app], #app');
		if (!vueRoot) return true;
		return vueRoot.__vue__ !== undefined || vueRoot.__vue_app__ !== undefined;
	})()
`

// JSjQueryReady checks if jQuery AJAX requests are complete.
const JSjQueryReady = `
	(function() {
		if (typeof jQuery === 'undefined' && typeof $ === 'undefined') return true;
		var jq = jQuery || $;
		return jq.active === 0;
	})()
`
