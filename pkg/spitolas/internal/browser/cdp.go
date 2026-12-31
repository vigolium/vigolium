package browser

import (
	"fmt"

	"github.com/go-rod/rod/lib/proto"
)

// GetEventListeners uses CDP to get event listeners for an element.
// Note: This requires Chrome DevTools and getEventListeners is only available
// in the console context, not in regular page evaluation.
func (p *Page) GetEventListeners(selector string) (map[string]interface{}, error) {
	// getEventListeners is only available in DevTools console
	// We need to use Runtime.evaluate with includeCommandLineAPI: true
	script := fmt.Sprintf(`
		(function() {
			const el = document.querySelector(%q);
			if (!el) return null;
			if (typeof getEventListeners !== 'function') return null;
			return getEventListeners(el);
		})()
	`, selector)

	ctxID, err := p.evalContextID()
	if err != nil {
		return nil, err
	}
	result, err := proto.RuntimeEvaluate{
		Expression:            script,
		ContextID:             ctxID,
		IncludeCommandLineAPI: true,
		ReturnByValue:         true,
	}.Call(p.boundedPage(0))

	if err != nil {
		return nil, err
	}

	if result.ExceptionDetails != nil {
		return nil, fmt.Errorf("CDP exception: %s", result.ExceptionDetails.Text)
	}

	val := result.Result.Value.Val()
	if val == nil {
		return nil, nil
	}

	if m, ok := val.(map[string]interface{}); ok {
		return m, nil
	}

	return nil, nil
}

// EnableNetwork enables network domain for interception.
func (p *Page) EnableNetwork() error {
	return proto.NetworkEnable{}.Call(p.boundedPage(0))
}

// SetRequestInterception enables request interception.
func (p *Page) SetRequestInterception(patterns []string) error {
	urlPatterns := make([]*proto.FetchRequestPattern, len(patterns))
	for i, pattern := range patterns {
		urlPatterns[i] = &proto.FetchRequestPattern{
			URLPattern: pattern,
		}
	}

	return proto.FetchEnable{
		Patterns: urlPatterns,
	}.Call(p.boundedPage(0))
}

// GetLayoutMetrics returns page layout metrics.
func (p *Page) GetLayoutMetrics() (*LayoutMetrics, error) {
	result, err := proto.PageGetLayoutMetrics{}.Call(p.boundedPage(0))
	if err != nil {
		return nil, err
	}

	return &LayoutMetrics{
		ContentWidth:   result.CSSContentSize.Width,
		ContentHeight:  result.CSSContentSize.Height,
		ViewportX:      result.CSSVisualViewport.PageX,
		ViewportY:      result.CSSVisualViewport.PageY,
		ViewportWidth:  result.CSSVisualViewport.ClientWidth,
		ViewportHeight: result.CSSVisualViewport.ClientHeight,
	}, nil
}

// LayoutMetrics represents page layout metrics.
type LayoutMetrics struct {
	ContentWidth   float64
	ContentHeight  float64
	ViewportX      float64
	ViewportY      float64
	ViewportWidth  float64
	ViewportHeight float64
}

// Helper functions
