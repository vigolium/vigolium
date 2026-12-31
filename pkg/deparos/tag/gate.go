package tag

import (
	"bytes"
	"regexp"
)

// gatedPattern pairs a regex with cheap conditions that must hold for it to be
// able to match, so that the regex engine only runs on bodies that carry them.
// An unanchored (?i) regex has no literal prefix to skip on and costs about
// 20-200ns per body byte; a literal search costs well under 1ns.
//
// The gate never decides a match. It may let a body through that the regex
// rejects, but must never hold back one that the regex would accept.
type gatedPattern struct {
	re *regexp.Regexp

	// needs lists groups of lowercase ASCII literals. Every group must have at
	// least one literal present in the case-folded body.
	needs [][][]byte

	// also is an optional extra condition on the case-folded body.
	also func(folded []byte) bool
}

// gated compiles expr and attaches its required literal groups.
func gated(expr string, needs ...[][]byte) gatedPattern {
	return gatedPattern{re: regexp.MustCompile(expr), needs: needs}
}

// anyOf builds one literal group.
func anyOf(literals ...string) [][]byte {
	group := make([][]byte, len(literals))
	for i, literal := range literals {
		group[i] = []byte(literal)
	}
	return group
}

// match reports the same verdict as p.re.Match(body).
func (p *gatedPattern) match(body []byte, lower lowerBody) bool {
	return p.mayMatch(lower) && p.re.Match(body)
}

func (p *gatedPattern) mayMatch(lower lowerBody) bool {
	for _, group := range p.needs {
		if !containsAny(lower.folded, group) {
			return false
		}
	}
	return p.also == nil || p.also(lower.folded)
}

func containsAny(text []byte, literals [][]byte) bool {
	for _, literal := range literals {
		if bytes.Contains(text, literal) {
			return true
		}
	}
	return false
}

// lowerBody is a response body lowercased for literal checks.
type lowerBody struct {
	text []byte

	// folded is text with U+017F (ſ) replaced by "s". (?i) treats the two as
	// equal but lowercasing leaves ſ alone, so gates look here. The only other
	// non-ASCII rune that (?i) folds to an ASCII letter, the Kelvin sign, already
	// lowercases to a plain "k". It shares text's memory when there is no ſ.
	folded []byte
}

var longS = []byte("\u017f")

func newLowerBody(body []byte) lowerBody {
	text := bytes.ToLower(body)
	folded := text
	if bytes.Contains(text, longS) {
		folded = bytes.ReplaceAll(text, longS, []byte("s"))
	}
	return lowerBody{text: text, folded: folded}
}

// hasLineColumn reports whether text contains ":<digits>:<digits>)", the tail of
// a JavaScript stack frame.
func hasLineColumn(text []byte) bool {
	for {
		paren := bytes.IndexByte(text, ')')
		if paren < 0 {
			return false
		}
		if head, ok := cutColonDigits(text[:paren]); ok {
			if _, ok = cutColonDigits(head); ok {
				return true
			}
		}
		text = text[paren+1:]
	}
}

// cutColonDigits strips a trailing ":<digits>" from text.
func cutColonDigits(text []byte) ([]byte, bool) {
	i := len(text)
	for i > 0 && text[i-1] >= '0' && text[i-1] <= '9' {
		i--
	}
	if i == len(text) || i == 0 || text[i-1] != ':' {
		return nil, false
	}
	return text[:i-1], true
}

// hasHexRun reports whether lowercased text contains 32 consecutive hex digits.
func hasHexRun(text []byte) bool {
	const run = 32
	// Any run of that length covers the byte at end-1, so on a non-hex byte the
	// next candidate starts right after it.
	for end := run; end <= len(text); {
		i := end - 1
		for i >= end-run && isLowerHex(text[i]) {
			i--
		}
		if i < end-run {
			return true
		}
		end = i + 1 + run
	}
	return false
}

func isLowerHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f'
}
