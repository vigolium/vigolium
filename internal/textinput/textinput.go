// Package textinput prepares operator-supplied text (target lists, URL lists)
// for line-by-line reading.
package textinput

import (
	"io"

	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// NewReader returns r with a leading Unicode byte-order mark handled: a UTF-8
// BOM is dropped, and UTF-16 input announced by its BOM (what Windows
// PowerShell's `>` writes) is transcoded to UTF-8. Input without a BOM passes
// through byte for byte, invalid UTF-8 included.
func NewReader(r io.Reader) io.Reader {
	return transform.NewReader(r, unicode.BOMOverride(transform.Nop))
}

// String is NewReader for content already in memory.
func String(s string) string {
	out, _, err := transform.String(unicode.BOMOverride(transform.Nop), s)
	if err != nil {
		return s
	}
	return out
}
