package httpmsg

// encoding.go - Encoding/decoding utilities for URL encoding, Base64, and string/bytes conversion

// UrlDecodeBytes decodes a URL-encoded byte array.
//
// Algorithm:
//  1. Loop through each byte
//  2. Convert '+' to space (byte 32)
//  3. Decode %XX hex sequences
//  4. Handle %uXXXX unicode sequences (4 hex digits)
//  5. Copy other bytes as-is
//
// Example:
//
//	UrlDecodeBytes([]byte("hello+world"))      // Returns []byte("hello world")
//	UrlDecodeBytes([]byte("a%3Db%26c%3Dd"))    // Returns []byte("a=b&c=d")
//
// Parameters:
//   - data: URL-encoded byte array to decode
//
// Returns:
//   - Decoded byte array
//   - Error if decoding fails (for API consistency, though current implementation doesn't error)
func UrlDecodeBytes(data []byte) ([]byte, error) {
	if data == nil {
		return nil, nil
	}

	decoded := DecodeQueryValue(string(data))
	return []byte(decoded), nil
}
