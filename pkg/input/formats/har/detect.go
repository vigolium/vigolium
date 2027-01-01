package har

import (
	"bytes"
)

// IsHAR reports whether data is the head of an HTTP Archive: a JSON object
// whose `log` member carries a `version` and a `creator` or `entries`.
//
// All of them are required because a HAR arrives through the same slot as a
// plain URL list (-i with the default -I urls), so the sniff displaces the URL
// parser and must not do so for arbitrary JSON. A URL list is never a JSON
// object, which is what makes this safe at all.
func IsHAR(data []byte) bool {
	// A UTF-8 BOM is common on archives exported from Windows tooling.
	head := bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	head = bytes.TrimLeft(head, " \t\r\n")
	if len(head) == 0 || head[0] != '{' {
		return false
	}
	if !bytes.Contains(head, []byte(`"log"`)) || !bytes.Contains(head, []byte(`"version"`)) {
		return false
	}
	return bytes.Contains(head, []byte(`"creator"`)) || bytes.Contains(head, []byte(`"entries"`))
}
