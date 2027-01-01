package osint

import (
	"net/url"
	"slices"
	"strings"
)

// redactor removes API keys from error text. Several sources put the key in the
// request URL, and Go's HTTP errors (and uncover's) quote that URL.
type redactor struct{ replacer *strings.Replacer }

// minSecretLen keeps short key parts (an account id, "1") from mangling
// unrelated text.
const minSecretLen = 6

func newRedactor(providers map[string][]string) redactor {
	var secrets []string
	for _, keys := range providers {
		for _, k := range keys {
			for _, part := range append(strings.FieldsFunc(k, func(r rune) bool { return r == ':' || r == ',' }), k) {
				if len(part) >= minSecretLen {
					secrets = append(secrets, part, url.QueryEscape(part), url.PathEscape(part))
				}
			}
		}
	}
	// Longest first, so a key is not left half-replaced by one of its parts.
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	var pairs []string
	for _, s := range slices.Compact(secrets) {
		pairs = append(pairs, s, "[redacted]")
	}
	return redactor{strings.NewReplacer(pairs...)}
}

// text removes the secrets from an error message and puts it on one line: joined
// errors come one per line, often the same one several times.
func (r redactor) text(s string) string {
	var lines []string
	for line := range strings.Lines(r.replacer.Replace(s)) {
		lines = addUnique(lines, strings.TrimSpace(line))
	}
	return strings.Join(lines, "; ")
}
