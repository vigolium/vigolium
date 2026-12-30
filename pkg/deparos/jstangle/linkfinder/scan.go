package linkfinder

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
)

// anchoredScan finds the same matches as FindAllStringSubmatch on an unanchored
// (?i) pattern, without walking the regex engine over the whole body. Such a
// pattern has no literal prefix the engine could skip to, so it costs 30-800ns
// per byte on a JS bundle. Every pattern used here can only begin at a few
// recognizable places, so those are located first and the pattern is tried,
// anchored, at each of them in order.
//
// The patterns use no \b, ^ or $, so a match depends only on the text from its
// start onwards and an anchored attempt on data[start:] sees what an unanchored
// search would.
type anchoredScan struct {
	plain    *regexp.Regexp
	anchored *regexp.Regexp

	// starts returns, for an ASCII-lowercased body, a superset of the offsets
	// where the pattern can begin.
	starts func(lower []byte) []int
}

func newAnchoredScan(plain *regexp.Regexp, starts func(lower []byte) []int) *anchoredScan {
	return &anchoredScan{
		plain:    plain,
		anchored: regexp.MustCompile(`\A(?:` + plain.String() + `)`),
		starts:   starts,
	}
}

var (
	urlScan         = newAnchoredScan(urlRegex, urlStarts)
	windowOpenScan  = newAnchoredScan(windowOpenRegex, windowOpenStarts)
	htmlHrefScan    = newAnchoredScan(htmlHrefPattern, htmlHrefStarts)
	jsAttributeScan = newAnchoredScan(jsAttributePattern, jsAttributeStarts)
	jsPropertyScan  = newAnchoredScan(jsPropertyPattern, jsPropertyStarts)
	jsVariableScan  = newAnchoredScan(jsVariablePattern, jsVariableStarts)
	jsHTTPScan      = newAnchoredScan(jsHTTPMethodPattern, jsHTTPStarts)
)

// scanText is a body prepared for anchoredScan.
type scanText struct {
	data string

	// lower is data with A-Z lowercased, byte for byte, so offsets agree. It is
	// nil when data holds one of the two non-ASCII runes that (?i) folds to an
	// ASCII letter, U+017F (ſ, "s") and U+212A (Kelvin sign, "k"). Byte-wise
	// lowercasing would miss those, so such a body gets the plain search.
	lower []byte
}

func newScanText(data string) scanText {
	if strings.Contains(data, "\u017f") || strings.Contains(data, "\u212a") {
		return scanText{data: data}
	}
	lower := []byte(data)
	for i, c := range lower {
		if c >= 'A' && c <= 'Z' {
			lower[i] = c + 'a' - 'A'
		}
	}
	return scanText{data: data, lower: lower}
}

// findAll returns what s.plain.FindAllStringSubmatch(text.data, -1) returns.
func (s *anchoredScan) findAll(text scanText) [][]string {
	if text.lower == nil {
		return s.plain.FindAllStringSubmatch(text.data, -1)
	}
	starts := s.starts(text.lower)
	slices.Sort(starts)

	var matches [][]string
	next := 0 // matches do not overlap: the search resumes where the last one ended
	for _, start := range starts {
		if start < next {
			continue
		}
		if m := s.anchored.FindStringSubmatch(text.data[start:]); m != nil {
			matches = append(matches, m)
			next = start + len(m[0])
		} else {
			next = start + 1
		}
	}
	return matches
}

// appendIndexes appends the offset of every occurrence of literal in lower.
func appendIndexes(starts []int, lower []byte, literal string) []int {
	needle := []byte(literal)
	for from := 0; ; {
		i := bytes.Index(lower[from:], needle)
		if i < 0 {
			return starts
		}
		starts = append(starts, from+i)
		from += i + len(needle)
	}
}

func literalStarts(lower []byte, literals ...string) []int {
	var starts []int
	for _, literal := range literals {
		starts = appendIndexes(starts, lower, literal)
	}
	return starts
}

func urlStarts(lower []byte) []int { return literalStarts(lower, "http://", "https://") }

func windowOpenStarts(lower []byte) []int { return literalStarts(lower, "window.open(") }

// "path" also covers "pathname".
func jsPropertyStarts(lower []byte) []int { return literalStarts(lower, "url", "path", "file") }

// jsVariableStarts finds the declaration keywords. The pattern allows no space
// after the keyword, so a keyword can also be the head of a longer word. All such
// keywords in one word share the text that follows the word and so match or fail
// together; only the first is kept, or a long "varvarvar..." would be rescanned
// from each of them.
func jsVariableStarts(lower []byte) []int {
	found := literalStarts(lower, "const", "let", "var")
	slices.Sort(found)
	starts := found[:0]
	wordEnd := 0 // end of the last word whose first keyword was kept
	for _, start := range found {
		end := start + len("var") // also the length of "let"
		if lower[start] == 'c' {
			end = start + len("const")
		}
		if end < len(lower) && isWordByte(lower[end]) {
			if start < wordEnd {
				continue
			}
			for end < len(lower) && isWordByte(lower[end]) {
				end++
			}
			wordEnd = end
		}
		starts = append(starts, start)
	}
	return starts
}

// jsHTTPStarts finds fetch and [req|request].open calls, and <receiver>.<method>(
// calls by walking back from each parenthesis.
func jsHTTPStarts(lower []byte) []int {
	starts := literalStarts(lower, "fetch", "req.open(", "request.open(")
	for from := 0; ; {
		i := bytes.IndexByte(lower[from:], '(')
		if i < 0 {
			return starts
		}
		paren := from + i
		from = paren + 1

		dot := paren - 1
		for dot >= 0 && paren-dot <= len("option") && isLetterByte(lower[dot]) {
			dot--
		}
		if dot < 1 || lower[dot] != '.' {
			continue
		}
		switch string(lower[dot+1 : paren]) {
		case "get", "post", "fetch", "patch", "delete", "option", "put", "ajax":
		default:
			continue
		}
		// Any single letter can be the receiver, as can "$" or a client name.
		if c := lower[dot-1]; c == '$' || isLetterByte(c) {
			starts = append(starts, dot-1)
		}
		for _, name := range [...]string{"axios", "jquery", "instance", "http"} {
			if bytes.HasSuffix(lower[:dot], []byte(name)) {
				starts = append(starts, dot-len(name))
			}
		}
	}
}

func jsAttributeStarts(lower []byte) []int {
	return attributeStarts(lower, func(c byte) bool {
		return isWordByte(c) || c == '.' || c == '-' || c == ':'
	})
}

func htmlHrefStarts(lower []byte) []int {
	return attributeStarts(lower, func(c byte) bool {
		// The class [a-z0-9.-_] holds the range '.' to '_', not a literal '-'.
		return c >= '.' && c <= '_' || c >= 'a' && c <= 'z'
	})
}

// attributeStarts finds the whitespace that opens an attribute whose name holds
// href, src or action, where inName accepts the bytes allowed before that word.
func attributeStarts(lower []byte, inName func(byte) bool) []int {
	var starts []int
	for _, word := range [...]string{"href", "src", "action"} {
		// Walking back stops at the previous occurrence: reaching it means both
		// are in the same name, whose start is already known.
		previous := -1
		for from := 0; ; {
			i := bytes.Index(lower[from:], []byte(word))
			if i < 0 {
				break
			}
			at := from + i
			k := at - 1
			for k > previous && inName(lower[k]) {
				k--
			}
			if k > previous && isSpaceByte(lower[k]) {
				starts = append(starts, k)
			}
			previous = at
			from = at + len(word)
		}
	}
	return starts
}

// The byte classes below take ASCII-lowercased input.

func isLetterByte(c byte) bool { return c >= 'a' && c <= 'z' }

func isWordByte(c byte) bool { return isLetterByte(c) || c >= '0' && c <= '9' || c == '_' }

// isSpaceByte matches the regex class \s.
func isSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\r'
}
