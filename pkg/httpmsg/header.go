package httpmsg

import (
	"strings"
)

// HttpHeader represents an HTTP header with name and value.
type HttpHeader struct {
	Name  string
	Value string
}

// ParseHttpHeader parses a header line in "Name: Value" format.
// Returns empty HttpHeader if the line is invalid.
func ParseHttpHeader(line string) HttpHeader {
	idx := strings.Index(line, ":")
	if idx <= 0 {
		return HttpHeader{}
	}
	name := line[:idx]
	value := ""
	if idx+1 < len(line) {
		value = strings.TrimLeft(line[idx+1:], " ")
	}
	return HttpHeader{Name: name, Value: value}
}

// String returns the header as "Name: Value" format.
func (h HttpHeader) String() string {
	return h.Name + ": " + h.Value
}

// FindHttpHeader searches for a header by name (case-insensitive) in a slice of headers.
// Returns the value and true if found, empty string and false otherwise.
func FindHttpHeader(headers []HttpHeader, name string) (string, bool) {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value, true
		}
	}
	return "", false
}

// HttpHeadersContain checks if headers contain a header with the given name (case-insensitive).
func HttpHeadersContain(headers []HttpHeader, name string) bool {
	_, found := FindHttpHeader(headers, name)
	return found
}

// ParseHeadersFromStrings converts a slice of header strings to HttpHeader slice.
// Skips the first line (request/status line) automatically.
func ParseHeadersFromStrings(headerStrings []string) []HttpHeader {
	if len(headerStrings) <= 1 {
		return nil
	}
	result := make([]HttpHeader, 0, len(headerStrings)-1)
	for i := 1; i < len(headerStrings); i++ {
		h := ParseHttpHeader(headerStrings[i])
		if h.Name != "" {
			result = append(result, h)
		}
	}
	return result
}

// HeadersToStrings converts HttpHeader slice to string slice.
// Useful for rebuilding raw HTTP messages.
func HeadersToStrings(headers []HttpHeader) []string {
	result := make([]string, len(headers))
	for i, h := range headers {
		result[i] = h.String()
	}
	return result
}
