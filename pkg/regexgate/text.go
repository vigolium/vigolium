package regexgate

import "strings"

// The only non-ASCII runes that Unicode simple case folding maps onto ASCII
// letters, and so the only ones a `(?i)` ASCII pattern can match.
const (
	kelvinSign = '\u212A' // folds to k; ToLower also maps it to k
	longS      = '\u017F' // folds to s; already lowercase, so ToLower keeps it
)

// Text is a string paired with the case-folded copy the literal gate searches.
//
// In the folded copy every ASCII letter is lowercase, KELVIN SIGN is "k" and
// LATIN SMALL LETTER LONG S is "s". Other non-ASCII content is unspecified, since
// the gate never searches for it. The copy is not offset-compatible with the raw
// string and is only ever used for containment checks.
type Text struct {
	raw    string
	folded string
}

// String returns the original string.
func (t Text) String() string { return t.raw }

// NewText folds raw. For a response body use HttpResponse.BodyText, which
// computes this once and shares it between modules.
func NewText(raw string) Text {
	i := 0
	for i < len(raw) && raw[i] < 0x80 && (raw[i] < 'A' || raw[i] > 'Z') {
		i++
	}
	if i == len(raw) {
		return Text{raw: raw, folded: raw}
	}
	// Byte-wise rather than strings.ToLower: that rewrites each invalid byte to a
	// three-byte U+FFFD, tripling the size of a binary body. This never grows.
	out := []byte(raw)
	n := i
	for ; i < len(raw); i++ {
		c := raw[i]
		switch {
		case 'A' <= c && c <= 'Z':
			c += 'a' - 'A'
		case c == 0xC5 && strings.HasPrefix(raw[i:], string(longS)):
			c, i = 's', i+1
		case c == 0xE2 && strings.HasPrefix(raw[i:], string(kelvinSign)):
			c, i = 'k', i+2
		}
		out[n] = c
		n++
	}
	return Text{raw: raw, folded: string(out[:n])}
}

// NewTextFromLower is NewText for callers that already hold
// lower == strings.ToLower(raw); it normally reuses lower without copying.
func NewTextFromLower(raw, lower string) Text {
	return Text{raw: raw, folded: strings.ReplaceAll(lower, string(longS), "s")}
}
