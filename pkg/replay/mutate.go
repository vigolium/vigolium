package replay

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// applyMutations resolves mutations against the insertion points of
// raw, returns the mutated bytes for the first non-conflicting payload
// group, and surfaces unmatched names plus the count of leftover
// groups so the caller can decide whether to re-fire.
//
// Unmatched names are returned as data, not errors — callers often
// want to act on partial matches rather than abort.
func applyMutations(raw []byte, mutations []Mutation) (mutated []byte, payloads []string, unmatched []string, additionalGroups int, err error) {
	points, err := httpmsg.CreateAllInsertionPoints(raw, false)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("parse insertion points: %w", err)
	}
	payloadMap := httpmsg.PayloadMap{}
	for _, m := range mutations {
		// Name is a point's identity locator (id, id#2, user.id) or a plain
		// name one point carries; a name several points share is refused
		// rather than silently mutating the first.
		ip, err := httpmsg.ResolveInsertionPoint(points, m.Type, m.Name)
		if err != nil {
			return nil, nil, nil, 0, fmt.Errorf("mutation %q: %w", m.Name, err)
		}
		if ip == nil {
			unmatched = append(unmatched, m.Name)
			continue
		}
		payloadMap[ip] = []byte(m.Payload)
		payloads = append(payloads, m.Payload)
	}
	if len(payloadMap) == 0 {
		return nil, payloads, unmatched, 0, fmt.Errorf("no insertion points matched")
	}
	built, err := httpmsg.BuildRequestWithPayloads(raw, payloadMap)
	if err != nil {
		return nil, payloads, unmatched, 0, fmt.Errorf("build mutated request: %w", err)
	}
	additionalGroups = len(built) - 1
	return built[0], payloads, unmatched, additionalGroups, nil
}

// overlayHeaders rewrites raw's header block, replacing each named header
// outright (case-insensitively) and appending the ones that aren't present.
//
// Uses httpmsg.AddOrReplaceHeader, not utils.AddOrReplaceHeader: the utils
// variant's GetHeaderOffsets never matches a header name, so replacing an
// existing header silently *appended a duplicate* instead — a `-H 'Cookie: ...'`
// override left the original Cookie first on the wire, where servers read it.
//
// A header that fails to apply is skipped rather than aborting the overlay: the
// caller's other overrides are still worth sending, and the assembled request is
// reported back in the result for inspection.
func overlayHeaders(raw []byte, overlay map[string]string) []byte {
	// Sorted so a multi-header overlay assembles deterministically; map order
	// would otherwise shuffle appended headers between runs.
	names := make([]string, 0, len(overlay))
	for k := range overlay {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		updated, err := httpmsg.AddOrReplaceHeader(raw, name, overlay[name])
		if err != nil {
			continue
		}
		raw = updated
	}
	return raw
}

// ParseHeaderFlag parses a "Name: value" or "Name=value" CLI flag.
func ParseHeaderFlag(s string) (name, value string, err error) {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, ":"); i > 0 {
		return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), nil
	}
	if i := strings.Index(s, "="); i > 0 {
		return strings.TrimSpace(s[:i]), s[i+1:], nil
	}
	return "", "", fmt.Errorf("expected 'Name: value' or 'Name=value', got %q", s)
}
