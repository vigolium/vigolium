package httpmsg

// encoder.go - Encoder interface and all implementations
// Consolidated from: encoder.go, encoder_noop.go, encoder_json_string.go,
//                    encoder_json_escape.go, encoder_url.go, encoder_url_extended.go,
//                    encoder_base64.go, encoder_gzip.go

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strconv"
)

// =============================================================================
// Interface
// =============================================================================

// Encoder defines the interface for encoding payloads at insertion points.
type Encoder interface {
	// Encode encodes the payload and adjusts offset positions.
	// payload: the bytes to encode
	// offsets: [startOffset, endOffset] pair that will be updated to reflect encoded positions
	// Returns: encoded bytes
	Encode(payload []byte, offsets []int) []byte

	// Decode reverses the encoding to recover original payload.
	// encoded: the encoded bytes
	// Returns: decoded bytes
	Decode(encoded []byte) []byte
}

// =============================================================================
// NoopEncoder - Passthrough encoder
// =============================================================================

// NoopEncoder is a passthrough encoder that returns payloads unchanged.
type NoopEncoder struct{}

// Encode returns the payload unchanged.
func (e *NoopEncoder) Encode(payload []byte, offsets []int) []byte {
	return payload
}

// Decode returns the encoded payload unchanged.
func (e *NoopEncoder) Decode(encoded []byte) []byte {
	return encoded
}

// =============================================================================
// JSONEscapeEncoder - Full JSON escaping
// =============================================================================

// JSONEscapeEncoder performs full JSON escaping including all control characters.
// Handles: " → \", / → \/, \ → \\, plus \n, \r, \t, \b, \f, and \u00xx for non-printable
type JSONEscapeEncoder struct{}

// Encode performs full JSON escaping and tracks offset positions.
func (e *JSONEscapeEncoder) Encode(payload []byte, offsets []int) []byte {
	var buf bytes.Buffer
	updatedOffsets := []int{offsets[0], offsets[1]}

	for i := 0; i < len(payload); i++ {
		e.updateOffsets(offsets, updatedOffsets, buf.Len(), i)
		b := payload[i]

		switch b {
		case 34, 47, 92: // ", /, \
			buf.WriteByte(92) // \
			buf.WriteByte(b)
		case 8: // \b
			buf.WriteByte(92)
			buf.WriteByte(98)
		case 12: // \f
			buf.WriteByte(92)
			buf.WriteByte(102)
		case 10: // \n
			buf.WriteByte(92)
			buf.WriteByte(110)
		case 13: // \r
			buf.WriteByte(92)
			buf.WriteByte(114)
		case 9: // \t
			buf.WriteByte(92)
			buf.WriteByte(116)
		default:
			if b < 32 || b > 127 {
				// Non-printable or non-ASCII: encode as \u00xx
				unicodeStr := fmt.Sprintf("\\u00%02x", b)
				buf.WriteString(unicodeStr)
			} else {
				buf.WriteByte(b)
			}
		}
	}

	e.updateOffsets(offsets, updatedOffsets, buf.Len(), len(payload))
	offsets[0] = updatedOffsets[0]
	offsets[1] = updatedOffsets[1]

	return buf.Bytes()
}

func (e *JSONEscapeEncoder) updateOffsets(originalOffsets, updatedOffsets []int, bufferSize, inputPos int) {
	if inputPos == originalOffsets[0] {
		updatedOffsets[0] = bufferSize
	}
	if inputPos == originalOffsets[1] {
		updatedOffsets[1] = bufferSize
	}
}

// Decode reverses full JSON escaping.
func (e *JSONEscapeEncoder) Decode(encoded []byte) []byte {
	var buf bytes.Buffer

	for i := 0; i < len(encoded); i++ {
		b := encoded[i]

		if b == 92 { // \
			i++
			if i < len(encoded) {
				b = encoded[i]
			}

			switch b {
			case 34, 47, 92: // ", /, \
				buf.WriteByte(b)
			case 98: // b
				buf.WriteByte(8) // \b
			case 102: // f
				buf.WriteByte(12) // \f
			case 110: // n
				buf.WriteByte(10) // \n
			case 114: // r
				buf.WriteByte(13) // \r
			case 116: // t
				buf.WriteByte(9) // \t
			case 117: // u (unicode escape)
				if i+4 < len(encoded) {
					// Parse \u00xx format - skip "00" prefix
					i += 3
					hexStr := string(encoded[i : i+2])
					if val, err := strconv.ParseInt(hexStr, 16, 32); err == nil {
						buf.WriteByte(byte(val & 0xFF))
					}
					i++
				} else {
					i--
					buf.Write(encoded[i:])
					i = len(encoded)
				}
			default:
				buf.WriteByte(b)
			}
		} else {
			buf.WriteByte(b)
		}
	}

	return buf.Bytes()
}

// =============================================================================
// URLEncoder - URL percent-encoding with custom charset
// =============================================================================

// hexChars is the lookup table for hex digit encoding (UPPERCASE)
var hexChars = []byte{'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'}

// URLEncoder implements URL percent-encoding with custom charset support.
type URLEncoder struct {
	allowedChars map[byte]bool
}

// NewURLEncoder creates a new URL encoder instance.
func NewURLEncoder() *URLEncoder {
	return &URLEncoder{
		allowedChars: make(map[byte]bool),
	}
}

// Encode performs URL encoding with offset tracking.
func (e *URLEncoder) Encode(input []byte, offsets []int) []byte {
	if len(input) == 0 {
		return input
	}

	if len(offsets) < 2 {
		offsets = []int{0, 0}
	}

	var output bytes.Buffer
	tempOffsets := []int{offsets[0], offsets[1]}

	for i := 0; i < len(input); i++ {
		updateOffsets(offsets, tempOffsets, output.Len(), i)
		b := input[i]

		// Check if byte is in custom allowed set
		if e.allowedChars[b] {
			output.WriteByte(b)
			continue
		}

		// Check special characters that should be encoded
		switch b {
		case ' ', '"', '#', '%', '&', '+', ',', '/', ':', ';', '<', '=', '>', '?', '\\', '^', '`', '{', '|', '}':
			percentEncode(&output, b)
			continue
		}

		// Check if byte is non-printable
		if isNonPrintable(b) {
			percentEncode(&output, b)
			continue
		}

		output.WriteByte(b)
	}

	updateOffsets(offsets, tempOffsets, output.Len(), len(input))
	offsets[0] = tempOffsets[0]
	offsets[1] = tempOffsets[1]

	return output.Bytes()
}

// Decode performs URL decoding.
func (e *URLEncoder) Decode(input []byte) []byte {
	decoded, _ := UrlDecodeBytes(input)
	return decoded
}

// AddAllowedChar adds a character to the allowed set (won't be encoded).
func (e *URLEncoder) AddAllowedChar(c byte) {
	e.allowedChars[c] = true
}

// RemoveAllowedChar removes a character from the allowed set.
func (e *URLEncoder) RemoveAllowedChar(c byte) {
	delete(e.allowedChars, c)
}

// updateOffsets updates offset positions during encoding.
func updateOffsets(originalOffsets []int, tempOffsets []int, currentOutputSize int, currentInputPos int) {
	if currentInputPos == originalOffsets[0] {
		tempOffsets[0] = currentOutputSize
	}
	if currentInputPos == originalOffsets[1] {
		tempOffsets[1] = currentOutputSize
	}
}

// isNonPrintable checks if a byte is non-printable (< 32 or >= 127).
func isNonPrintable(b byte) bool {
	return b < 32 || b >= 127
}

// percentEncode writes a byte as percent-encoded %XX format.
func percentEncode(output *bytes.Buffer, b byte) {
	output.WriteByte('%')
	val := uint8(b)
	output.WriteByte(hexChars[val/16])
	output.WriteByte(hexChars[val%16])
}

// =============================================================================
// Base64Encoder - Base64 encoding with offset tracking
// =============================================================================

// Base64Encoder implements Base64 encoding with offset tracking. The zero
// value (and NewBase64Encoder) is the standard padded alphabet; urlAlphabet
// selects the RFC 4648 URL-safe alphabet ('-', '_') and unpadded drops the
// '=' padding, so a nested value is re-encoded exactly the way it was found.
type Base64Encoder struct {
	urlAlphabet bool
	unpadded    bool
}

// NewBase64EncoderVariant returns a Base64 encoder for one of the four RFC 4648
// variants: standard or URL-safe alphabet, padded or not.
func NewBase64EncoderVariant(urlAlphabet, padded bool) *Base64Encoder {
	return &Base64Encoder{urlAlphabet: urlAlphabet, unpadded: !padded}
}

// encoding returns the base64.Encoding this encoder writes.
func (e *Base64Encoder) encoding() *base64.Encoding {
	switch {
	case e.urlAlphabet && e.unpadded:
		return base64.RawURLEncoding
	case e.urlAlphabet:
		return base64.URLEncoding
	case e.unpadded:
		return base64.RawStdEncoding
	default:
		return base64.StdEncoding
	}
}

// NewBase64Encoder creates a new Base64 encoder in standard mode.
func NewBase64Encoder() *Base64Encoder {
	return &Base64Encoder{}
}

// Encode performs Base64 encoding with offset tracking.
func (e *Base64Encoder) Encode(input []byte, offsets []int) []byte {
	if len(input) == 0 {
		return input
	}

	if len(offsets) < 2 {
		offsets = []int{0, 0}
	}

	origStart := offsets[0]
	origEnd := offsets[1]

	encoded := e.encoding().EncodeToString(input)

	// Track offsets proportionally
	inputLen := len(input)
	outputLen := len(encoded)

	if inputLen > 0 {
		if origStart > 0 {
			offsets[0] = (origStart * outputLen) / inputLen
		} else {
			offsets[0] = 0
		}

		if origEnd > 0 {
			offsets[1] = (origEnd * outputLen) / inputLen
		} else {
			offsets[1] = outputLen
		}
	}

	return []byte(encoded)
}

// Decode performs Base64 decoding.
func (e *Base64Encoder) Decode(input []byte) []byte {
	if len(input) == 0 {
		return input
	}

	if e.urlAlphabet || e.unpadded {
		decoded, err := e.encoding().DecodeString(string(bytes.TrimSpace(input)))
		if err != nil {
			return input
		}
		return decoded
	}
	cleaned := removeNonBase64(input)
	decoded, err := base64.StdEncoding.DecodeString(string(cleaned))
	if err != nil {
		return input
	}
	return decoded
}

func removeNonBase64(input []byte) []byte {
	var cleaned bytes.Buffer
	for _, b := range input {
		if isValidBase64Char(b) {
			cleaned.WriteByte(b)
		}
	}
	return cleaned.Bytes()
}

func isValidBase64Char(b byte) bool {
	if b >= 'A' && b <= 'Z' {
		return true
	}
	if b >= 'a' && b <= 'z' {
		return true
	}
	if b >= '0' && b <= '9' {
		return true
	}
	if b == '+' || b == '/' || b == '=' {
		return true
	}
	return false
}
