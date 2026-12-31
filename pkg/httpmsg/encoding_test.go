package httpmsg

import (
	"bytes"
	"testing"
)

// TestUrlDecodeBytes tests URL decoding of byte arrays
func TestUrlDecodeBytes(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		expected []byte
	}{
		{
			name:     "simple text",
			input:    []byte("hello"),
			expected: []byte("hello"),
		},
		{
			name:     "text with plus",
			input:    []byte("hello+world"),
			expected: []byte("hello world"),
		},
		{
			name:     "text with percent encoding",
			input:    []byte("a%3Db%26c%3Dd"),
			expected: []byte("a=b&c=d"),
		},
		{
			name:     "nil input",
			input:    nil,
			expected: nil,
		},
		{
			name:     "empty bytes",
			input:    []byte{},
			expected: []byte{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := UrlDecodeBytes(tt.input)
			if err != nil {
				t.Errorf("UrlDecodeBytes(%q) returned error: %v", tt.input, err)
			}
			if !bytes.Equal(result, tt.expected) {
				t.Errorf("UrlDecodeBytes(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

// Benchmarks

func BenchmarkUrlDecodeBytes(b *testing.B) {
	input := []byte("hello+world+this+is+a+test+string+with+spaces")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = UrlDecodeBytes(input)
	}
}
