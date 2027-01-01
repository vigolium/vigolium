package httpmsg

// request_builder_headers.go - HTTP header manipulation functions
//
// This file contains all header operations:
// - Core: AddHeader, RemoveHeader, UpdateContentLength
// - Extensions: Replace, Get, Has, ContentType, Host

// ==================== CORE HEADER OPERATIONS ====================

// AddHeader adds a new header to an HTTP message.
//
// Algorithm:
//  1. Find header end position (before separator)
//  2. Write message up to that position
//  3. Write new header bytes
//  4. Write CRLF
//  5. Write rest of message from that position onward
//  6. Return new message
//
// Parameters:
//   - message: Original HTTP message
//   - name: Header name
//   - value: Header value
//
// Returns:
//   - Modified HTTP message with new header
//   - Error if message is malformed
//
// Example:
//
//	request := []byte("GET / HTTP/1.1\r\n\r\n")
//	modified, _ := AddHeader(request, "Host", "example.com")
//	// Returns: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
func AddHeader(message []byte, name, value string) ([]byte, error) {
	return AddHeaders(message, [][2]string{{name, value}})
}

// AddHeaders appends every header in pairs, in order, after the existing
// headers in one copy of message (AddHeader once per pair copies it per pair).
func AddHeaders(message []byte, pairs [][2]string) ([]byte, error) {
	if message == nil {
		return nil, nil
	}

	var headerBytes []byte
	for _, p := range pairs {
		headerBytes = append(headerBytes, buildHeaderLine(p[0], p[1])...)
		headerBytes = append(headerBytes, CR, LF)
	}

	// Find header end position
	// This is the position BEFORE the final CRLF of the separator
	headerEndPos := findHeaderEndPosition(message, 0)
	if headerEndPos == -1 {
		// No separator found, treat entire message as headers
		headerEndPos = len(message)
	}

	// Calculate new message size
	newSize := headerEndPos + len(headerBytes) + (len(message) - headerEndPos)
	result := make([]byte, 0, newSize)

	// Write message up to header end
	result = append(result, message[:headerEndPos]...)

	// Write new header lines, each CRLF-terminated
	result = append(result, headerBytes...)

	// Write rest of message from header end
	result = append(result, message[headerEndPos:]...)

	return result, nil
}

// RemoveHeader removes a header from an HTTP message.
//
// Algorithm:
//  1. Extract all headers and body offset
//  2. Filter out matching header (case-insensitive)
//  3. Rebuild message
//
// Parameters:
//   - message: Original HTTP message
//   - name: Header name to remove (case-insensitive)
//
// Returns:
//   - Modified HTTP message without the header
//   - Error if message is malformed
//
// Example:
//
//	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n")
//	modified, _ := RemoveHeader(request, "User-Agent")
//	// Returns: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
func RemoveHeader(message []byte, name string) ([]byte, error) {
	if message == nil {
		return nil, nil
	}

	// Extract all headers and body offset
	headers, _, bodyOffset, err := ExtractAllHeaders(message)
	if err != nil {
		return nil, err
	}

	// Filter out matching header (case-insensitive)
	filteredHeaders := make([]string, 0, len(headers))
	for _, header := range headers {
		// Extract header name (everything before ':')
		headerName := extractHeaderName(header)

		// Skip matching header (case-insensitive comparison)
		if EqualsCaseInsensitive(headerName, name) {
			continue
		}

		filteredHeaders = append(filteredHeaders, header)
	}

	// Get body if present
	var body []byte
	if bodyOffset < len(message) {
		body = message[bodyOffset:]
	}

	// Rebuild message
	return BuildHttpMessage(filteredHeaders, body), nil
}

// UpdateContentLength updates or adds Content-Length header.
//
// Algorithm:
//  1. Find body offset (CRLF CRLF or LF LF, as the header parser does)
//  2. If no separator, return unchanged
//  3. Extract headers
//  4. Calculate body length
//  5. If body exists OR Content-Length header exists, update/add it
//  6. Return updated message
//
// Parameters:
//   - message: HTTP message
//
// Returns:
//   - Message with correct Content-Length
//   - Error if message is malformed
//
// Example:
//
//	request := []byte("POST / HTTP/1.1\r\nHost: example.com\r\n\r\ntest")
//	updated, _ := UpdateContentLength(request)
//	// Returns: "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\ntest"
func UpdateContentLength(message []byte) ([]byte, error) {
	if message == nil {
		return nil, nil
	}

	// Find the body with the same rule ExtractAllHeaders uses below (CRLF CRLF
	// or LF LF, whichever comes first). A CRLF-only search disagreed with the
	// header parse on LF-only requests: either no separator was found and the
	// stale Content-Length was kept, or a CRLF CRLF inside the body was taken
	// for the separator and the bytes before it were dropped.
	bodyOffset := FindHeaderBodySeparator(message, 0)
	if bodyOffset == -1 {
		// No separator found, return unchanged
		return message, nil
	}

	// Extract headers
	headers, _, _, err := ExtractAllHeaders(message)
	if err != nil {
		return nil, err
	}

	// Calculate body length
	bodyLength := len(message) - bodyOffset

	// Only update if body exists OR Content-Length header already present
	hasContentLength := Header(headers, "Content-Length") != ""

	if bodyLength > 0 || hasContentLength {
		// Remove existing Content-Length
		headers = removeHeaderFromList(headers, "Content-Length")

		// Add new Content-Length with correct value
		// Using loop-based int to string conversion
		contentLengthValue := intToString(bodyLength)
		headers = append(headers, "Content-Length: "+contentLengthValue)
	}

	// Get body if present
	var body []byte
	if bodyOffset < len(message) {
		body = message[bodyOffset:]
	}

	// Rebuild message
	return BuildHttpMessage(headers, body), nil
}

// ==================== HELPER FUNCTIONS ====================

// findHeaderEndPosition finds the position where headers end (before final separator CRLF).
//
// Algorithm:
//  1. Search for CRLF CRLF sequence (13 10 13 10)
//  2. If found, return position after first CRLF, before second CRLF
//  3. Also check for LF LF sequence (10 10)
//  4. If found, return position after first LF, before second LF
//  5. Return -1 if not found
//
// This is used by AddHeader to insert headers before the final separator.
func findHeaderEndPosition(message []byte, startOffset int) int {
	if message == nil {
		return -1
	}

	length := len(message)

	// Search for CRLF CRLF or LF LF
	for i := startOffset; i < length-3; i++ {
		// Check for CRLF CRLF (13 10 13 10)
		if message[i] == CR && message[i+1] == LF &&
			message[i+2] == CR && message[i+3] == LF {
			// Return position after first CRLF
			return i + 2
		}

		// Check for LF LF (10 10)
		if message[i] == LF && message[i+1] == LF {
			// Return position after first LF
			return i + 1
		}
	}

	// Edge case: check last few bytes for LF LF
	if length >= 3 {
		for i := length - 3; i < length-1; i++ {
			if message[i] == LF && message[i+1] == LF {
				return i + 1
			}
		}
	}

	return -1
}

// removeHeaderFromList removes a header from a header list (case-insensitive).
// Helper for UpdateContentLength and RemoveHeader.
//
// Algorithm:
//  1. Loop through headers
//  2. Skip matching header name (case-insensitive)
//  3. Keep all other headers
func removeHeaderFromList(headers []string, name string) []string {
	result := make([]string, 0, len(headers))
	for _, header := range headers {
		headerName := extractHeaderName(header)
		if !EqualsCaseInsensitive(headerName, name) {
			result = append(result, header)
		}
	}
	return result
}

// ==================== EXTENSION API: HEADER OPERATIONS ====================

// ReplaceHeader atomically replaces a header value (remove + add).
//
// Algorithm:
//  1. Remove existing header if present
//  2. Add new header
//
// Parameters:
//   - request: HTTP request bytes
//   - name: Header name
//   - value: New header value
//
// Returns:
//   - Modified request with replaced header
//   - Error if request malformed
//
// Example:
//
//	modified, _ := ReplaceHeader(request, "User-Agent", "CustomAgent/1.0")
func ReplaceHeader(request []byte, name, value string) ([]byte, error) {
	// Remove existing header (ignores if not present)
	modified, err := RemoveHeader(request, name)
	if err != nil {
		return nil, err
	}

	// Add new header
	return AddHeader(modified, name, value)
}

// AddOrReplaceHeader adds header if not exists, replaces if exists.
//
// Algorithm:
//  1. Check if header exists
//  2. If exists, replace; if not, add
//
// Parameters:
//   - request: HTTP request bytes
//   - name: Header name
//   - value: Header value
//
// Returns:
//   - Modified request with header set
//   - Error if request malformed
//
// Example:
//
//	modified, _ := AddOrReplaceHeader(request, "Authorization", "Bearer token")
func AddOrReplaceHeader(request []byte, name, value string) ([]byte, error) {
	return ReplaceHeader(request, name, value)
}

// GetHeaderValue extracts a header value directly from request bytes.
//
// Algorithm:
//  1. Extract headers using ExtractAllHeaders
//  2. Use GetHeader to find value
//
// Parameters:
//   - request: HTTP request bytes
//   - name: Header name (case-insensitive)
//
// Returns:
//   - Header value (empty string if not found)
//   - Error if request malformed
//
// Example:
//
//	contentType, _ := GetHeaderValue(request, "Content-Type")
func GetHeaderValue(request []byte, name string) (string, error) {
	headers, _, _, err := ExtractAllHeaders(request)
	if err != nil {
		return "", err
	}

	return Header(headers, name), nil
}

// HasHeader checks if a header exists in the request.
//
// Algorithm:
//  1. Get header value
//  2. Return true if not empty
//
// Parameters:
//   - request: HTTP request bytes
//   - name: Header name (case-insensitive)
//
// Returns:
//   - true if header exists
//   - Error if request malformed
//
// Example:
//
//	hasAuth, _ := HasHeader(request, "Authorization")
func HasHeader(request []byte, name string) (bool, error) {
	value, err := GetHeaderValue(request, name)
	if err != nil {
		return false, err
	}

	return value != "", nil
}

// GetContentType extracts the Content-Type header value.
//
// Algorithm:
//  1. Call GetHeaderValue for "Content-Type"
//
// Parameters:
//   - request: HTTP request bytes
//
// Returns:
//   - Content-Type value
//   - Error if request malformed
//
// Example:
//
//	contentType, _ := GetContentType(request)
func GetContentType(request []byte) (string, error) {
	return GetHeaderValue(request, "Content-Type")
}

// SetContentType sets the Content-Type header.
//
// Algorithm:
//  1. Call ReplaceHeader for "Content-Type"
//
// Parameters:
//   - request: HTTP request bytes
//   - contentType: Content-Type value
//
// Returns:
//   - Modified request with Content-Type set
//   - Error if request malformed
//
// Example:
//
//	modified, _ := SetContentType(request, "application/json")
func SetContentType(request []byte, contentType string) ([]byte, error) {
	return ReplaceHeader(request, "Content-Type", contentType)
}

// GetHost extracts the Host header value.
//
// Algorithm:
//  1. Call GetHeaderValue for "Host"
//
// Parameters:
//   - request: HTTP request bytes
//
// Returns:
//   - Host value
//   - Error if request malformed
//
// Example:
//
//	host, _ := GetHost(request)
func GetHost(request []byte) (string, error) {
	return GetHeaderValue(request, "Host")
}

// GetHeaderOffsets returns [lineStart, valueStart, valueEnd] offsets for a header.
//
// Algorithm:
//  1. Search through headers line by line
//  2. Find header with matching name (case-insensitive)
//  3. Return offsets: [lineStart, valueStart, valueEnd]
//     - lineStart: Position where header line begins
//     - valueStart: Position where header value begins (after ": ")
//     - valueEnd: Position where header value ends (before CRLF)
//  4. Return nil if header not found
//
// Parameters:
//   - request: HTTP request bytes
//   - name: Header name to find (case-insensitive)
//
// Returns:
//   - []int{lineStart, valueStart, valueEnd} or nil if not found
//
// Example:
//
//	offsets := GetHeaderOffsets(request, "Host")
//	// For "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
//	// offsets = [16, 22, 33] (line at 16, value "example.com" from 22 to 33)
func GetHeaderOffsets(request []byte, name string) []int {
	if request == nil || name == "" {
		return nil
	}

	length := len(request)
	lineStart := 0

	// Skip first line (request line)
	for i := 0; i < length-1; i++ {
		if request[i] == LF {
			lineStart = i + 1
			break
		}
	}

	// Search through headers
	for lineStart < length {
		// Find end of line (LF)
		lineEnd := lineStart
		for lineEnd < length && request[lineEnd] != LF {
			lineEnd++
		}

		// Check for empty line (end of headers)
		if lineEnd == lineStart || (lineEnd == lineStart+1 && request[lineStart] == CR) {
			break
		}

		// Find colon position
		colonPos := -1
		for i := lineStart; i < lineEnd; i++ {
			if request[i] == ':' {
				colonPos = i
				break
			}
		}

		if colonPos != -1 {
			// Extract header name
			headerName := string(request[lineStart:colonPos])

			// Case-insensitive comparison
			if EqualsCaseInsensitive(headerName, name) {
				// Found the header
				// valueStart is after colon (and optional space)
				valueStart := colonPos + 1
				if valueStart < lineEnd && request[valueStart] == ' ' {
					valueStart++
				}

				// valueEnd is before CRLF
				valueEnd := lineEnd
				if valueEnd > valueStart && request[valueEnd-1] == CR {
					valueEnd--
				}

				return []int{lineStart, valueStart, valueEnd}
			}
		}

		// Move to next line
		lineStart = lineEnd + 1
	}

	return nil
}
