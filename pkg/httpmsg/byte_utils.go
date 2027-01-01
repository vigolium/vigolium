package httpmsg

// byte_utils.go - Byte array utilities for HTTP message parsing

const (
	// HTTP line ending bytes
	CR = byte(13) // \r (0x0D)
	LF = byte(10) // \n (0x0A)
)

// FindBodyOffset finds the offset where the HTTP body starts in a request or response.
// This is the position immediately after the header/body separator.
//
// Algorithm:
//  1. Search for CRLF CRLF sequence (0x0D 0x0A 0x0D 0x0A)
//  2. If not found, search for LF LF sequence (0x0A 0x0A)
//  3. If found, return offset AFTER the separator (body start position)
//  4. Handle edge case: check last 2 bytes for LF LF if main loop didn't find it
//  5. If no separator found, return length of data (no body)
//
// Example:
//
//	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\nBODY")
//	offset := FindBodyOffset(request)
//	// Returns 38 (position where "BODY" starts)
//
// Parameters:
//   - request: HTTP request or response bytes
//
// Returns:
//   - Offset where body starts (after the separator)
//   - If no separator found, returns len(request)
func FindBodyOffset(request []byte) int {
	if request == nil {
		return -1
	}

	length := len(request)
	offset := -1

	// Main loop: search for CRLF CRLF or LF LF
	for i := 0; i < length-3; i++ {
		// Check for CRLF CRLF (13 10 13 10)
		if request[i] == CR && request[i+1] == LF &&
			request[i+2] == CR && request[i+3] == LF {
			offset = i + 4
			break
		}

		// Check for LF LF (10 10)
		if request[i] == LF && request[i+1] == LF {
			offset = i + 2
			break
		}
	}

	// Edge case: check last 2 bytes for LF LF
	if offset == -1 && length >= 3 {
		for i := length - 3; i < length-1; i++ {
			if request[i] == LF && request[i+1] == LF {
				offset = i + 2
				break
			}
		}
	}

	// If no separator found, return length (no body)
	if offset == -1 {
		return length
	}

	return offset
}

// SliceBytes performs safe byte slicing with bounds checking.
//
// Example:
//
//	data := []byte("hello world")
//	slice := SliceBytes(data, 0, 5)  // Returns []byte("hello")
//	slice := SliceBytes(data, 6, 20) // Returns []byte("world") - capped at length
//
// Parameters:
//   - data: Source byte array
//   - start: Start index (inclusive)
//   - end: End index (exclusive)
//
// Returns:
//   - Sliced byte array
//   - Empty slice if start >= len(data)
//   - Capped at len(data) if end > len(data)
func SliceBytes(data []byte, start, end int) []byte {
	if data == nil {
		return nil
	}

	length := len(data)

	// Bounds checking
	if start < 0 {
		start = 0
	}
	if start >= length {
		return []byte{}
	}
	if end < start {
		return []byte{}
	}
	if end > length {
		end = length
	}

	// Return the subslice
	return data[start:end]
}

// IndexOfByte finds the first occurrence of a target byte starting from startOffset.
//
// Algorithm:
//  1. Loop from startOffset to end of array
//  2. Compare each byte with target
//  3. Return index of first match
//  4. Return -1 if not found
//
// Example:
//
//	data := []byte("hello")
//	idx := IndexOfByte(data, 'l', 0)  // Returns 2 (first 'l')
//	idx := IndexOfByte(data, 'l', 3)  // Returns 3 (second 'l')
//	idx := IndexOfByte(data, 'x', 0)  // Returns -1 (not found)
//
// Parameters:
//   - data: Byte array to search in
//   - target: Byte to find
//   - startOffset: Position to start searching from
//
// Returns:
//   - Index of first occurrence, or -1 if not found
func IndexOfByte(data []byte, target byte, startOffset int) int {
	if data == nil {
		return -1
	}

	length := len(data)
	if startOffset < 0 {
		startOffset = 0
	}

	// Loop-based byte-by-byte search (NO REGEX per requirements)
	for i := startOffset; i < length; i++ {
		if data[i] == target {
			return i
		}
	}

	return -1
}

// IndexOfBytes finds the first occurrence of a target byte sequence starting from startOffset.
//
// Algorithm:
//  1. Loop from startOffset to end
//  2. For each position, check if target sequence matches
//  3. Use nested loop for multi-byte matching
//  4. Return index of first match
//  5. Return -1 if not found
//
// Example:
//
//	data := []byte("hello world")
//	idx := IndexOfBytes(data, []byte("wor"), 0)  // Returns 6
//	idx := IndexOfBytes(data, []byte("xyz"), 0)  // Returns -1
//
// Parameters:
//   - data: Byte array to search in
//   - target: Byte sequence to find
//   - startOffset: Position to start searching from
//
// Returns:
//   - Index of first occurrence, or -1 if not found
func IndexOfBytes(data []byte, target []byte, startOffset int) int {
	if data == nil || target == nil {
		return -1
	}

	dataLen := len(data)
	targetLen := len(target)

	if targetLen == 0 {
		return startOffset
	}
	if startOffset < 0 {
		startOffset = 0
	}
	if startOffset+targetLen > dataLen {
		return -1
	}

	// Loop-based byte-by-byte comparison
	for i := startOffset; i <= dataLen-targetLen; i++ {
		// Check if target sequence matches at position i
		matched := true
		for j := 0; j < targetLen; j++ {
			if data[i+j] != target[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}

	return -1
}
