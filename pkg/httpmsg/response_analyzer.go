package httpmsg

// response_analyzer.go - HTTP response analysis
//
// Uses loop-based parsing (no regex) with char-by-char parsing patterns.

import (
	"time"
)

// ResponseInfo represents parsed HTTP response information.
type ResponseInfo struct {
	// StatusCode is the HTTP status code
	StatusCode int16

	// Headers is the list of HTTP headers (including status line)
	Headers []string

	// BodyOffset is the byte offset where response body starts
	BodyOffset int

	// StatedMimeType is the MIME type from Content-Type header
	StatedMimeType string

	// InferredMimeType is the inferred MIME type from body content
	InferredMimeType string

	// Cookies is the list of parsed Set-Cookie headers
	Cookies []*Cookie
}

// Cookie represents an HTTP cookie from Set-Cookie header.
type Cookie struct {
	// Name is the cookie name
	Name string

	// Value is the cookie value
	Value string

	// Domain is the domain attribute
	Domain string

	// Path is the path attribute
	Path string

	// Expiration is the expires/max-age timestamp
	// Returns nil if no expiration set
	Expiration *time.Time
}

// parseStatusLine extracts HTTP status code from status line.
//
// Status line format: "HTTP/1.1 200 OK"
// Uses loop-based parsing (NO REGEX)
//
// Parameters:
//   - statusLine: First line of HTTP response
//
// Returns:
//   - Status code as int16 (short in Java)
//   - Returns 0 if parsing fails
//
// Example:
//
//	code := parseStatusLine("HTTP/1.1 200 OK")
//	// code = 200
func parseStatusLine(statusLine string) int16 {
	if statusLine == "" {
		return 0
	}

	// Parse tokens separated by spaces
	tokens := parseTokens(statusLine, ' ')

	// Need at least 2 tokens: "HTTP/1.1" and "200"
	if len(tokens) < 2 {
		return 0
	}

	// Second token is status code
	statusCodeStr := tokens[1]

	// Loop-based integer parsing (no strconv)
	statusCode := parseShort(statusCodeStr)

	return statusCode
}

// parseSetCookieHeaders parses all Set-Cookie headers into Cookie objects.
//
// Algorithm:
//  1. Loop through all headers
//  2. Find Set-Cookie headers (case-insensitive check)
//  3. Parse cookie name=value
//  4. Parse cookie attributes: Domain, Path, Expires
//  5. Create Cookie object for each Set-Cookie
//
// Parameters:
//   - headers: List of HTTP headers
//
// Returns:
//   - List of parsed Cookie objects
//
// Example:
//
//	headers := []string{"HTTP/1.1 200 OK", "Set-Cookie: id=123; Domain=.example.com; Path=/"}
//	cookies := parseSetCookieHeaders(headers)
//	// cookies[0].Name = "id", Value = "123", Domain = ".example.com"
func parseSetCookieHeaders(headers []string) []*Cookie {
	var cookies []*Cookie

	// Loop through headers looking for Set-Cookie
	for _, header := range headers {
		// Check if this is a Set-Cookie header (case-insensitive)
		if len(header) >= 11 && startsWithCaseInsensitive(header, "set-cookie:") {
			// Parse this Set-Cookie header
			cookie := parseSetCookie(header)
			if cookie != nil {
				cookies = append(cookies, cookie)
			}
		}
	}

	return cookies
}

// parseSetCookie parses a single Set-Cookie header value into a Cookie object.
//
// Algorithm:
//  1. Extract cookie name=value before first semicolon
//  2. Loop through attributes after semicolons
//  3. Parse Domain attribute
//  4. Parse Expires attribute
//  5. Parse Path attribute
//
// Set-Cookie format: "name=value; Domain=.example.com; Path=/; Expires=..."
// Uses loop-based parsing (NO REGEX)
//
// Parameters:
//   - setCookieValue: Complete Set-Cookie header line
//
// Returns:
//   - Parsed Cookie object, or nil if parsing fails
//
// Example:
//
//	cookie := parseSetCookie("Set-Cookie: id=123; Domain=.example.com; Path=/")
//	// cookie.Name = "id", Value = "123", Domain = "example.com", Path = "/"
func parseSetCookie(setCookieValue string) *Cookie {
	if len(setCookieValue) < 11 {
		return nil
	}

	// Skip "Set-Cookie:" prefix (11 characters)
	value := setCookieValue[11:]

	// Extract cookie name=value before first semicolon
	name, cookieValue, remaining := extractCookieNameValue(value)
	if name == "" {
		return nil
	}

	cookie := &Cookie{
		Name:  name,
		Value: cookieValue,
	}

	// Parse attributes after semicolons
	parsePosition := 0
	for parsePosition < len(remaining) {
		// Find next attribute (between semicolons)
		attrStart := parsePosition

		// Skip leading whitespace and semicolons
		for attrStart < len(remaining) && (remaining[attrStart] == ' ' || remaining[attrStart] == ';') {
			attrStart++
		}
		if attrStart >= len(remaining) {
			break
		}

		// Find end of attribute name (before '=' or ';')
		attrNameEnd := attrStart
		for attrNameEnd < len(remaining) && remaining[attrNameEnd] != '=' && remaining[attrNameEnd] != ';' {
			attrNameEnd++
		}

		attrName := TrimSpace(remaining[attrStart:attrNameEnd])

		// Check if there's a value (after '=')
		attrValueStart := attrNameEnd
		attrValueEnd := attrNameEnd

		if attrNameEnd < len(remaining) && remaining[attrNameEnd] == '=' {
			attrValueStart = attrNameEnd + 1

			// Find end of attribute value (before next ';')
			attrValueEnd = attrValueStart
			for attrValueEnd < len(remaining) && remaining[attrValueEnd] != ';' {
				attrValueEnd++
			}
		}

		attrValue := ""
		if attrValueStart < len(remaining) {
			attrValue = TrimSpace(remaining[attrValueStart:attrValueEnd])
		}

		// Parse specific attributes

		// Domain attribute
		if EqualsCaseInsensitive(attrName, "domain") {
			// Remove leading dots and wildcards
			domain := attrValue
			for len(domain) > 0 && (domain[0] == '.' || domain[0] == '*') {
				domain = domain[1:]
			}
			cookie.Domain = domain
		}

		// Path attribute
		if EqualsCaseInsensitive(attrName, "path") {
			cookie.Path = attrValue
		}

		// Expires attribute
		if EqualsCaseInsensitive(attrName, "expires") {
			expiration := parseExpirationDate(attrValue)
			cookie.Expiration = expiration
		}

		// Max-Age attribute (takes precedence over Expires)
		if EqualsCaseInsensitive(attrName, "max-age") {
			maxAge := parseInt(attrValue)
			if maxAge > 0 {
				expTime := time.Now().Add(time.Duration(maxAge) * time.Second)
				cookie.Expiration = &expTime
			}
		}

		// Move to next attribute
		parsePosition = attrValueEnd
		if parsePosition < len(remaining) && remaining[parsePosition] == ';' {
			parsePosition++
		}
	}

	return cookie
}

// extractCookieNameValue extracts cookie name and value from Set-Cookie header.
//
// Algorithm:
//  1. Find first semicolon
//  2. Extract substring before semicolon
//  3. Find equals sign
//  4. Extract name and value
//
// Parameters:
//   - value: Set-Cookie value after "Set-Cookie:" prefix
//
// Returns:
//   - name: Cookie name
//   - cookieValue: Cookie value
//   - remaining: Remaining string after name=value (for attributes)
//
// Example:
//
//	name, value, remaining := extractCookieNameValue(" id=123; Domain=.example.com")
//	// name = "id", value = "123", remaining = "; Domain=.example.com"
func extractCookieNameValue(value string) (name, cookieValue, remaining string) {
	// Find first semicolon
	semiIdx := FindCharIndex(value, SEMI)

	nameValuePart := value
	remaining = ""

	if semiIdx != -1 {
		// Extract part before semicolon
		nameValuePart = value[0:semiIdx]
		remaining = value[semiIdx:]
	}

	// Find equals sign
	equalsIdx := FindCharIndex(nameValuePart, EQ)

	if equalsIdx == -1 {
		// No equals sign, treat entire part as name
		name = TrimSpace(nameValuePart)
		cookieValue = ""
		return
	}

	// Extract name and value
	name = TrimSpace(nameValuePart[0:equalsIdx])
	cookieValue = TrimSpace(nameValuePart[equalsIdx+1:])

	return
}

// parseExpirationDate parses cookie expiration date string.
//
// Algorithm:
//  1. Try multiple date formats
//  2. Return first successful parse
//  3. Return nil if all formats fail
//
// Supported formats:
//   - "EEE, d-MMM-yyyy HH:mm:ss Z"  (e.g., "Mon, 01-Jan-2024 00:00:00 GMT")
//   - "EEE, d MMM yyyy HH:mm:ss Z"  (e.g., "Mon, 01 Jan 2024 00:00:00 GMT")
//
// Parameters:
//   - dateStr: Date string from Expires attribute
//
// Returns:
//   - Parsed time, or nil if parsing fails
//
// Example:
//
//	t := parseExpirationDate("Mon, 01-Jan-2024 00:00:00 GMT")
//	// t is parsed time.Time for Jan 1, 2024
func parseExpirationDate(dateStr string) *time.Time {
	if dateStr == "" {
		return nil
	}

	// Try common cookie date formats
	formats := []string{
		"Mon, 02-Jan-2006 15:04:05 MST",
		"Mon, 02 Jan 2006 15:04:05 MST",
		"Monday, 02-Jan-06 15:04:05 MST",
		"Monday, 02 Jan 06 15:04:05 MST",
		"Mon, 2-Jan-2006 15:04:05 MST",
		"Mon, 2 Jan 2006 15:04:05 MST",
	}

	for _, format := range formats {
		t, err := time.Parse(format, dateStr)
		if err == nil {
			// Adjust 2-digit years to 1900s or 2000s
			year := t.Year()
			if year < 100 {
				if year < 70 {
					t = t.AddDate(2000-year, 0, 0)
				} else {
					t = t.AddDate(1900-year, 0, 0)
				}
			}
			return &t
		}
	}

	// All formats failed
	return nil
}

// Helper functions

// parseTokens splits string by delimiter into tokens.
// Loop-based implementation (no strings.Split).
//
// Parameters:
//   - s: String to tokenize
//   - delimiter: Delimiter character
//
// Returns:
//   - List of tokens
func parseTokens(s string, delimiter byte) []string {
	var tokens []string
	tokenStart := 0

	for i := 0; i < len(s); i++ {
		if s[i] == delimiter {
			// Found delimiter, extract token
			if i > tokenStart {
				token := s[tokenStart:i]
				tokens = append(tokens, token)
			}
			tokenStart = i + 1
		}
	}

	// Add final token
	if tokenStart < len(s) {
		token := s[tokenStart:]
		tokens = append(tokens, token)
	}

	return tokens
}

// parseShort parses string to int16 (short in Java).
// Loop-based integer parsing (NO strconv).
//
// Parameters:
//   - s: String to parse
//
// Returns:
//   - Parsed int16 value, or 0 if invalid
func parseShort(s string) int16 {
	if s == "" {
		return 0
	}

	// Handle negative numbers
	negative := false
	start := 0
	if s[0] == '-' {
		negative = true
		start = 1
	}

	// Parse digits
	var result int16 = 0
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			// Invalid character
			return 0
		}
		digit := int16(s[i] - '0')
		result = result*10 + digit
	}

	if negative {
		result = -result
	}

	return result
}

// parseInt parses string to int.
// Loop-based integer parsing (NO strconv).
//
// Parameters:
//   - s: String to parse
//
// Returns:
//   - Parsed int value, or 0 if invalid
func parseInt(s string) int {
	if s == "" {
		return 0
	}

	// Handle negative numbers
	negative := false
	start := 0
	if s[0] == '-' {
		negative = true
		start = 1
	}

	// Parse digits
	result := 0
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			// Invalid character
			return 0
		}
		digit := int(s[i] - '0')
		result = result*10 + digit
	}

	if negative {
		result = -result
	}

	return result
}

// startsWithCaseInsensitive checks if string starts with prefix (case-insensitive).
// Loop-based implementation.
//
// Parameters:
//   - s: String to check
//   - prefix: Prefix to match
//
// Returns:
//   - true if s starts with prefix (case-insensitive)
func startsWithCaseInsensitive(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}

	for i := 0; i < len(prefix); i++ {
		if ToLower(s[i]) != ToLower(prefix[i]) {
			return false
		}
	}

	return true
}

// hasPrefix checks if byte slice has given prefix.
// Loop-based byte-by-byte comparison.
//
// Parameters:
//   - data: Byte slice to check
//   - prefix: Prefix bytes to match
//
// Returns:
//   - true if data starts with prefix
func hasPrefix(data, prefix []byte) bool {
	if len(data) < len(prefix) {
		return false
	}

	for i := 0; i < len(prefix); i++ {
		if data[i] != prefix[i] {
			return false
		}
	}

	return true
}

// isWhitespaceByte checks if byte is whitespace.
// Checks for space, tab, CR, LF.
//
// Parameters:
//   - b: Byte to check
//
// Returns:
//   - true if whitespace
func isWhitespaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// ==================== RESPONSE/REQUEST DETECTION ====================

// GetStatusCode extracts status code from response.
//
// Algorithm:
//  1. Find first space (after HTTP version)
//  2. Find second space (after status code)
//  3. Parse status code between the two spaces
//
// Parameters:
//   - response: HTTP response bytes
//
// Returns:
//   - Status code as int16 (e.g., 200, 404, 500)
//   - Returns 0 if not a valid response
//
// Example:
//
//	code := GetStatusCode(response)  // "HTTP/1.1 404 Not Found" → 404
func GetStatusCode(response []byte) int16 {
	if len(response) < 12 {
		return 0
	}

	// Find first space (after HTTP version)
	firstSpace := -1
	for i := 0; i < len(response) && i < 20; i++ {
		if response[i] == ' ' {
			firstSpace = i
			break
		}
	}

	if firstSpace == -1 || firstSpace+4 > len(response) {
		return 0
	}

	// Find second space or line end (after status code)
	secondSpace := -1
	for i := firstSpace + 1; i < len(response) && i < firstSpace+5; i++ {
		if response[i] == ' ' || response[i] == CR || response[i] == LF {
			secondSpace = i
			break
		}
	}

	if secondSpace == -1 {
		secondSpace = firstSpace + 4 // Assume 3-digit code
		if secondSpace > len(response) {
			return 0
		}
	}

	// Parse status code
	codeStr := string(response[firstSpace+1 : secondSpace])
	return parseShort(codeStr)
}

// GetStartType detects content type from response body start.
//
// Algorithm:
//  1. Find body offset
//  2. Skip leading whitespace
//  3. Check for known content patterns
//  4. Return type identifier
//
// Parameters:
//   - response: HTTP response bytes
//
// Returns:
//   - Content type string: "[blank]", "<html", "<head", "text", etc.
//
// Example:
//
//	startType := GetStartType(response)  // "<html>..." → "<html"
//	startType := GetStartType(response)  // "{..." → "json"
func GetStartType(response []byte) string {
	if response == nil {
		return "[blank]"
	}

	// Find body offset
	bodyOffset := FindBodyOffset(response)
	if bodyOffset >= len(response) {
		return "[blank]"
	}

	body := response[bodyOffset:]
	if len(body) == 0 {
		return "[blank]"
	}

	// Skip leading whitespace
	start := 0
	for start < len(body) && isWhitespaceByte(body[start]) {
		start++
	}

	if start >= len(body) {
		return "[blank]"
	}

	// Check for known patterns
	remaining := body[start:]

	// HTML patterns
	if len(remaining) >= 5 && hasPrefix(remaining, []byte("<html")) {
		return "<html"
	}
	if len(remaining) >= 5 && hasPrefix(remaining, []byte("<HTML")) {
		return "<html"
	}
	if len(remaining) >= 5 && hasPrefix(remaining, []byte("<head")) {
		return "<head"
	}
	if len(remaining) >= 5 && hasPrefix(remaining, []byte("<HEAD")) {
		return "<head"
	}
	if len(remaining) >= 5 && hasPrefix(remaining, []byte("<body")) {
		return "<body"
	}
	if len(remaining) >= 5 && hasPrefix(remaining, []byte("<BODY")) {
		return "<body"
	}
	if len(remaining) >= 9 && hasPrefix(remaining, []byte("<!DOCTYPE")) {
		return "<!DOCTYPE"
	}
	if len(remaining) >= 9 && hasPrefix(remaining, []byte("<!doctype")) {
		return "<!DOCTYPE"
	}

	// JSON patterns
	if remaining[0] == '{' || remaining[0] == '[' {
		return "json"
	}

	// XML patterns
	if len(remaining) >= 5 && hasPrefix(remaining, []byte("<?xml")) {
		return "<?xml"
	}
	// HTML comment — treat as HTML (e.g. pages starting with license comments)
	if len(remaining) >= 4 && hasPrefix(remaining, []byte("<!--")) {
		return "<!--"
	}
	if remaining[0] == '<' {
		return "xml"
	}

	// Default to text
	return "text"
}
