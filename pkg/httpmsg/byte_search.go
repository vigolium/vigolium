package httpmsg

// byte_search.go - Byte search and replace utilities
//
// This file contains:
// - Exported: ContainsBytes, GetMatches
// - Internal: countByte, replaceBytes, replaceFirst

// ==================== EXPORTED FUNCTIONS ====================

// ContainsBytes checks if data contains the pattern.
//
// Algorithm:
//  1. Use IndexOfBytes to find first occurrence
//  2. Return true if found (index != -1)
//
// Parameters:
//   - data: Byte array to search in
//   - pattern: Byte pattern to find
//
// Returns:
//   - true if pattern is found in data
//   - false if pattern is nil or empty
//
// Example:
//
//	found := ContainsBytes(data, []byte("test"))  // true if "test" found
func ContainsBytes(data, pattern []byte) bool {
	if data == nil || pattern == nil || len(pattern) == 0 {
		return false
	}
	return IndexOfBytes(data, pattern, 0) != -1
}

// GetMatches returns all [start, end] positions of pattern in data.
//
// Algorithm:
//  1. Start from position 0
//  2. Find each occurrence using IndexOfBytes
//  3. Record [start, end] for each match
//  4. Continue until no more matches or limit reached
//  5. Return all positions
//
// Parameters:
//   - data: Byte array to search in
//   - pattern: Byte pattern to find
//   - limit: Maximum matches to find (-1 for unlimited)
//
// Returns:
//   - Slice of [2]int{start, end} positions for each match
//
// Example:
//
//	matches := GetMatches(data, []byte("ab"), -1)
//	// For "abcab", returns [][2]int{{0, 2}, {3, 5}}
func GetMatches(data, pattern []byte, limit int) [][2]int {
	if data == nil || pattern == nil || len(pattern) == 0 {
		return nil
	}

	var matches [][2]int
	pos := 0
	count := 0

	for limit < 0 || count < limit {

		idx := IndexOfBytes(data, pattern, pos)
		if idx == -1 {
			break
		}

		matches = append(matches, [2]int{idx, idx + len(pattern)})
		count++
		pos = idx + len(pattern)
	}

	return matches
}
