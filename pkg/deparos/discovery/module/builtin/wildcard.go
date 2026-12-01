package builtin

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/vigolium/vigolium/pkg/deparos/discovery/module"
	"github.com/vigolium/vigolium/pkg/deparos/discovery/module/wildcard"
	"github.com/vigolium/vigolium/pkg/deparos/discovery/queue"
	"go.uber.org/zap"
)

// WildcardModule detects and handles wildcard prefix responses.
// The count of sibling paths sharing a name prefix only decides when to ask;
// the engine's prefix probe (DirectoryEvent.ProbePrefix) decides the verdict.
//
// When a server returns responses for /admin, /adminxyz, /admin123 and for a
// random sibling under /admin as well, this module blocks further tasks with
// that prefix on that host.
type WildcardModule struct {
	*module.BaseModule

	// Track discovered paths by common prefix
	prefixTracker *wildcard.PrefixTracker

	// Threshold: N paths with the same prefix make it worth probing the host
	threshold int

	// Detected wildcard prefixes for blocking. Keys are URL prefixes:
	// scheme://host + path prefix.
	wildcardPrefixes sync.Map // map[string]struct{}

	// clearedPrefixes are URL prefixes whose probe answered "not a wildcard",
	// so later siblings do not ask again.
	clearedPrefixes sync.Map // map[string]struct{}

	logger *zap.Logger
}

// NewWildcardModule creates a new wildcard detection module.
func NewWildcardModule() *WildcardModule {
	// This module matches all paths (it observes everything)
	patterns := []module.Pattern{
		module.NewPattern(module.PatternPathRegex, ".*"),
	}

	return &WildcardModule{
		BaseModule: module.NewBaseModule(
			"wildcard",
			"Detect and block wildcard prefix responses",
			5, // Run early (before other modules)
			patterns,
		),
		prefixTracker: wildcard.NewPrefixTracker(),
		threshold:     3, // Need 3 paths with same prefix
		logger:        zap.NewNop(),
	}
}

// OnDirectoryMatch analyzes discovered directories for wildcard patterns.
func (m *WildcardModule) OnDirectoryMatch(ctx context.Context, event *module.DirectoryEvent) (*module.ModuleResult, error) {
	// Extract potential prefix from path
	prefix := m.prefixTracker.ExtractCommonPrefix(event.Path)
	if prefix == "" {
		// No common prefix found yet, just record this path
		// Use event.Path for both arguments since ExtractCommonPrefix compares paths
		m.prefixTracker.Add(event.Path, event.Path)
		return nil, nil
	}

	// Track this discovery with fingerprint
	// Use event.Path as fullPath for consistent path comparison
	stats := m.prefixTracker.AddWithFingerprint(prefix, event.Path, event.ResponseFingerprint)
	if stats.Count < m.threshold {
		return nil, nil
	}

	// A verdict blocks every task under scheme://host/prefix, so it is keyed
	// and anchored by origin: the same path prefix on another in-scope host is
	// a different question.
	origin := eventOrigin(event.URL)
	if origin == "" {
		return nil, nil
	}
	urlPrefix := origin + prefix

	if _, known := m.wildcardPrefixes.Load(urlPrefix); known {
		return wildcardVerdict(urlPrefix), nil
	}
	if _, cleared := m.clearedPrefixes.Load(urlPrefix); cleared {
		return nil, nil
	}

	// Sharing a name prefix is not evidence: /wp-admin/, /wp-content/ and
	// /wp-includes/ are three real directories. The count only decides when
	// it is worth asking the host.
	if event.ProbePrefix == nil {
		return nil, nil
	}
	wildcard, ok := event.ProbePrefix(ctx, prefix)
	if !ok {
		return nil, nil // could not ask; the next sibling asks again
	}
	if !wildcard {
		m.clearedPrefixes.Store(urlPrefix, struct{}{})
		return nil, nil
	}

	m.logger.Warn("Wildcard prefix CONFIRMED",
		zap.String("prefix", urlPrefix),
		zap.Int("count", stats.Count))
	m.prefixTracker.MarkWildcard(prefix)
	m.wildcardPrefixes.Store(urlPrefix, struct{}{})
	return wildcardVerdict(urlPrefix), nil
}

// wildcardVerdict stops recursion into the directory, blocks every later task
// whose URL starts with urlPrefix, and asks the engine to drop the queued ones
// but one. The pattern is anchored: unanchored, "/wp-.*" matched that text
// anywhere in any host's URL.
func wildcardVerdict(urlPrefix string) *module.ModuleResult {
	pattern := "^" + regexp.QuoteMeta(urlPrefix)
	return &module.ModuleResult{
		StopRecursion:     true,
		SkipDefaultLogic:  true,
		BlockTaskPatterns: []string{pattern},
		QueueCleanup: &module.QueueCleanupRequest{
			Pattern: pattern,
			Action:  module.QueueActionRemoveKeepOne,
		},
	}
}

// eventOrigin is scheme://host of a directory URL, "" when it has neither.
func eventOrigin(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// ShouldAddTask is called for EVERY task being added.
// Blocks tasks whose full URL starts with a known wildcard URL prefix.
func (m *WildcardModule) ShouldAddTask(task queue.TaskInfo) bool {
	baseURL := string(task.FullURL())
	blocked := false
	m.wildcardPrefixes.Range(func(key, _ interface{}) bool {
		if prefix, ok := key.(string); ok && strings.HasPrefix(baseURL, prefix) {
			blocked = true
			return false
		}
		return true
	})
	if blocked {
		m.logger.Debug("Task blocked by wildcard module", zap.String("baseURL", baseURL))
	}
	return !blocked
}

// SetThreshold sets the detection threshold.
func (m *WildcardModule) SetThreshold(threshold int) {
	m.threshold = threshold
}

// GetWildcardPrefixes returns all detected wildcard prefixes.
func (m *WildcardModule) GetWildcardPrefixes() []string {
	return m.prefixTracker.GetWildcardPrefixes()
}

// Stats returns module statistics.
func (m *WildcardModule) Stats() (prefixCount, wildcardCount int) {
	return m.prefixTracker.PrefixCount(), m.prefixTracker.WildcardCount()
}
