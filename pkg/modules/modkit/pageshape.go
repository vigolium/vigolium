package modkit

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
)

// How much of a body PageShape reads. A document names its keys early, so JSON
// needs less.
const (
	pageShapeScanLimit     = 32 << 10
	pageShapeJSONScanLimit = 8 << 10
)

// PageShape returns a short stable key that two responses share when they are
// the same page served by different hosts or at different times, and "" when the
// response is absent. It is what `traffic --unique` groups by.
//
// NormalizedBodyHash is not that key: it strips the request URL and long digit
// and hex runs, but still hashes attribute values, scripts and the host's bare
// name, so a CSRF token, a CSP nonce, a build id or "Welcome to host17" splits
// one page into as many groups as there are hosts. A similarity digest (simhash)
// would tolerate all that, but near values cannot be grouped in SQL.
//
// So PageShape hashes only what stays: the status, the sequence of tag names, and
// the words a reader sees. Left out are attribute values, scripts, styles and
// comments, and every word that holds a digit, a dot, mixed case or a date name,
// or is a label of the request's host. For JSON the keys and the words of the
// values are read the same way, for a redirect only its destination, and a
// script or binary body is hashed as it is.
func PageShape(status int, contentType, location, host string, body []byte) string {
	host = strings.ToLower(host)
	h := shapeHash(fnvOffset)
	h.byte(byte(status))
	h.byte(byte(status >> 8))
	class := ClassifyContentType(contentType)
	scan := body[:min(len(body), pageShapeScanLimit)]
	switch trimmed := bytes.TrimLeft(scan, " \t\r\n"); {
	case location != "" && status >= 300 && status < 400:
		h.word(shapeLocation(location, host))
	case class == ContentClassBinary, strings.Contains(contentType, "javascript"), strings.Contains(contentType, "css"):
		h.raw(scan)
		h.byte(byte(len(body)))
	case class == ContentClassJSON, len(trimmed) > 0 && trimmed[0] == '{':
		h.json(trimmed[:min(len(trimmed), pageShapeJSONScanLimit)], host)
	default:
		h.markup(trimmed, host)
	}
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], uint64(h))
	return hex.EncodeToString(out[:])
}

// shapeLocation is a redirect target without its scheme, its query and the
// request's own host.
func shapeLocation(location, host string) string {
	loc, _, _ := strings.Cut(strings.ToLower(location), "?")
	if _, rest, ok := strings.Cut(loc, "://"); ok {
		loc = rest
	}
	if host != "" {
		bare := strings.TrimPrefix(host, "www.")
		loc = strings.Replace(strings.TrimPrefix(loc, "www."), bare, "~", 1)
	}
	return loc
}

// shapeHash is an FNV-1a 64 state.
type shapeHash uint64

const (
	fnvOffset = 14695981039346656037
	fnvPrime  = 1099511628211
)

func (h *shapeHash) byte(c byte) { *h = (*h ^ shapeHash(c)) * fnvPrime }

func (h *shapeHash) raw(b []byte) {
	for _, c := range b {
		h.byte(c)
	}
}

func (h *shapeHash) word(w string) {
	for i := 0; i < len(w); i++ {
		h.byte(w[i])
	}
	h.byte(0)
}

// markup hashes tag names and visible words.
func (h *shapeHash) markup(b []byte, host string) {
	for i := 0; i < len(b); {
		if b[i] != '<' {
			end := bytes.IndexByte(b[i:], '<')
			if end < 0 {
				end = len(b) - i
			}
			h.text(b[i:i+end], host)
			i += end
			continue
		}
		if bytes.HasPrefix(b[i:], []byte("<!--")) {
			i = skipPast(b, i, "-->")
			continue
		}
		name := i + 1
		for name < len(b) && (isShapeLetter(b[name]) || b[name] == '/' || isASCIIDigit(b[name])) {
			h.byte(b[name] | 0x20)
			name++
		}
		h.byte('<')
		tag := b[i+1 : name]
		i = skipPast(b, name, ">")
		switch {
		case bytes.EqualFold(tag, []byte("script")):
			i = skipToFold(b, i, "</script")
		case bytes.EqualFold(tag, []byte("style")):
			i = skipToFold(b, i, "</style")
		}
	}
}

func skipPast(b []byte, from int, mark string) int {
	if j := bytes.Index(b[from:], []byte(mark)); j >= 0 {
		return from + j + len(mark)
	}
	return len(b)
}

// skipToFold returns the position of the closing tag mark, in any case.
func skipToFold(b []byte, from int, mark string) int {
	for {
		j := bytes.Index(b[from:], []byte("</"))
		if j < 0 {
			return len(b)
		}
		from += j
		if len(b)-from >= len(mark) && bytes.EqualFold(b[from:from+len(mark)], []byte(mark)) {
			return from
		}
		from += 2
	}
}

// json hashes the words of every string in a JSON document, keys included.
func (h *shapeHash) json(b []byte, host string) {
	for i := 0; i < len(b); i++ {
		if b[i] != '"' {
			if b[i] == '{' || b[i] == '[' {
				h.byte(b[i])
			}
			continue
		}
		end := i + 1
		for end < len(b) && b[end] != '"' {
			if b[end] == '\\' {
				end++
			}
			end++
		}
		h.text(b[i+1:min(end, len(b))], host)
		i = end
	}
}

// text hashes the stable words of a run of text, lowercased.
func (h *shapeHash) text(b []byte, host string) {
	for i := 0; i < len(b); {
		if b[i] <= ' ' {
			i++
			continue
		}
		start := i
		for i < len(b) && b[i] > ' ' {
			i++
		}
		if w := stableWord(b[start:i]); w != nil && !isDateWord(w) && !isHostLabel(w, host) {
			for _, c := range w {
				if c < 0x80 {
					c |= 0x20
				}
				h.byte(c)
			}
			h.byte(0)
		}
	}
}

// stableWord trims punctuation off a run of non-space bytes and returns the
// word in it, or nil when it can be a value: it holds a digit, punctuation
// inside, or a capital after a lowercase letter.
func stableWord(w []byte) []byte {
	for len(w) > 0 && !isShapeLetter(w[0]) && !isASCIIDigit(w[0]) {
		w = w[1:]
	}
	for len(w) > 0 && !isShapeLetter(w[len(w)-1]) && !isASCIIDigit(w[len(w)-1]) {
		w = w[:len(w)-1]
	}
	if len(w) == 0 || len(w) > 32 {
		return nil
	}
	for i, c := range w {
		switch {
		case c >= 'A' && c <= 'Z' && i > 0 && w[i-1] >= 'a' && w[i-1] <= 'z':
			return nil
		case isShapeLetter(c), c == '-', c == '\'', c == '_':
		default:
			return nil
		}
	}
	return w
}

func isShapeLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' || c >= 0x80 }

// isDateWord reports whether w is a month, a weekday or a word that comes with a
// time of day.
func isDateWord(w []byte) bool {
	if len(w) < 2 || len(w) > 9 {
		return false
	}
	var buf [9]byte
	low := buf[:len(w)]
	for i, c := range w {
		low[i] = c | 0x20
	}
	switch string(low) {
	case "am", "pm", "gmt", "utc", "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "sept", "oct", "nov", "dec",
		"january", "february", "march", "april", "june", "july", "august", "september", "october", "november", "december",
		"mon", "tue", "wed", "thu", "fri", "sat", "sun",
		"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday":
		return true
	}
	return false
}

// isHostLabel reports whether w is one label of host.
func isHostLabel(w []byte, host string) bool {
	for len(host) >= len(w) {
		label, rest, more := strings.Cut(host, ".")
		if len(label) == len(w) && strings.EqualFold(label, string(w)) {
			return true
		}
		if !more {
			return false
		}
		host = rest
	}
	return false
}
