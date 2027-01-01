package httpmsg

// urlencoded_parser.go - URL-encoded body parameter parsing
//
// Uses loop-based parsing (no regex) with char-by-char parameter detection
// for application/x-www-form-urlencoded bodies.

// ParseURLEncodedBody parses application/x-www-form-urlencoded body parameters.
// This is the primary function for extracting parameters from POST body data.
//
// Algorithm:
//  1. Initialize position markers: pos, nameStart, nameEnd, valueStart, valueEnd
//  2. Loop through body bytes character by character
//  3. Skip leading CRLF/LF at parameter start
//  4. Find '=' character to separate name from value
//  5. Find '&' character to separate parameters
//  6. Handle edge cases: whitespace/control characters
//  7. Parse value portion after '='
//  8. Create Parameter object with type ParamBody
//  9. Move to next parameter
//
// Example:
//
//	request := []byte("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nname=John&age=30")
//	bodyOffset := FindBodyOffset(request)
//	params, err := ParseURLEncodedBody(request, bodyOffset)
//	// Returns:
//	//   [0] = {Type: ParamBody, Name: "name", Value: "John", NameStart: 74, NameEnd: 78, ValueStart: 79, ValueEnd: 83}
//	//   [1] = {Type: ParamBody, Name: "age", Value: "30", NameStart: 84, NameEnd: 87, ValueStart: 88, ValueEnd: 90}
//
// Parameters:
//   - request: Complete HTTP request bytes including headers and body
//   - bodyOffset: Byte offset where body starts (from FindBodyOffset)
//
// Returns:
//   - List of Parameter objects with ParamBody type
//   - Error if parsing fails (currently never returns error for compatibility)
func ParseURLEncodedBody(request []byte, bodyOffset int) ([]*Param, error) {
	if request == nil {
		return []*Param{}, nil
	}

	// Validate bodyOffset
	if bodyOffset < 0 || bodyOffset >= len(request) {
		return []*Param{}, nil
	}

	// Body extends from bodyOffset to end of request
	bodyEnd := len(request)

	// Parse parameters using core URL-encoded parsing logic
	// Key difference from query parsing: use ParamBody instead of ParamURL
	params := parseURLEncodedParameters(ParamBody, request, bodyOffset, bodyEnd)

	return params, nil
}
