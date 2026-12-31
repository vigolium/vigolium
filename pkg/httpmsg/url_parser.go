package httpmsg

// url_parser.go - URL parsing logic
//
// Uses loop-based character-by-character parsing (no regex, no net/url).

// GetDefaultPort returns the default port for a protocol.
//
// Parameters:
//   - protocol: Protocol string ("http", "https", etc.)
//
// Returns:
//   - Default port (80 for http, 443 for https)
//   - -1 if protocol is unknown
//
// Algorithm:
//  1. Convert protocol to lowercase using loop
//  2. Check for known protocols
//  3. Return corresponding default port
//
// Example:
//
//	port := GetDefaultPort("HTTP")
//	// Returns 80
//
//	port := GetDefaultPort("https")
//	// Returns 443
func GetDefaultPort(protocol string) int {
	// Convert to lowercase using loop (NO strings.ToLower)
	protocolLower := ToLowerString(protocol)

	switch protocolLower {
	case "http":
		return 80
	case "https":
		return 443
	case "ws":
		return 80
	case "wss":
		return 443
	default:
		return -1
	}
}

// ToLowerString converts a string to lowercase using loops (no strings.ToLower).
//
// Parameters:
//   - s: String to convert
//
// Returns:
//   - Lowercase version of string
//
// Algorithm:
//  1. Create result buffer
//  2. Loop through each character
//  3. Convert uppercase to lowercase using ToLower
//  4. Return result string
//
// Example:
//
//	lower := ToLowerString("HTTP")
//	// Returns "http"
func ToLowerString(s string) string {
	result := make([]byte, len(s))

	// Loop-based lowercase conversion
	for i := 0; i < len(s); i++ {
		result[i] = ToLower(s[i])
	}

	return string(result)
}
