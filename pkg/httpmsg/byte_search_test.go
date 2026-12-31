package httpmsg

import (
	"testing"
)

func TestContainsBytes(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		pattern  []byte
		expected bool
	}{
		{
			name:     "pattern found at start",
			data:     []byte("hello world"),
			pattern:  []byte("hello"),
			expected: true,
		},
		{
			name:     "pattern found in middle",
			data:     []byte("hello world"),
			pattern:  []byte("lo wo"),
			expected: true,
		},
		{
			name:     "pattern found at end",
			data:     []byte("hello world"),
			pattern:  []byte("world"),
			expected: true,
		},
		{
			name:     "pattern not found",
			data:     []byte("hello world"),
			pattern:  []byte("xyz"),
			expected: false,
		},
		{
			name:     "empty pattern",
			data:     []byte("hello"),
			pattern:  []byte{},
			expected: false,
		},
		{
			name:     "nil data",
			data:     nil,
			pattern:  []byte("test"),
			expected: false,
		},
		{
			name:     "nil pattern",
			data:     []byte("test"),
			pattern:  nil,
			expected: false,
		},
		{
			name:     "pattern longer than data",
			data:     []byte("hi"),
			pattern:  []byte("hello"),
			expected: false,
		},
		{
			name:     "exact match",
			data:     []byte("test"),
			pattern:  []byte("test"),
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ContainsBytes(tt.data, tt.pattern)
			if result != tt.expected {
				t.Errorf("ContainsBytes() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

func TestGetMatches(t *testing.T) {
	tests := []struct {
		name     string
		data     []byte
		pattern  []byte
		limit    int
		expected [][2]int
	}{
		{
			name:     "multiple matches unlimited",
			data:     []byte("abcabcabc"),
			pattern:  []byte("abc"),
			limit:    -1,
			expected: [][2]int{{0, 3}, {3, 6}, {6, 9}},
		},
		{
			name:     "multiple matches with limit",
			data:     []byte("abcabcabc"),
			pattern:  []byte("abc"),
			limit:    2,
			expected: [][2]int{{0, 3}, {3, 6}},
		},
		{
			name:     "single match",
			data:     []byte("hello world"),
			pattern:  []byte("world"),
			limit:    -1,
			expected: [][2]int{{6, 11}},
		},
		{
			name:     "no matches",
			data:     []byte("hello"),
			pattern:  []byte("xyz"),
			limit:    -1,
			expected: nil,
		},
		{
			name:     "empty pattern",
			data:     []byte("test"),
			pattern:  []byte{},
			limit:    -1,
			expected: nil,
		},
		{
			name:     "limit zero",
			data:     []byte("abcabc"),
			pattern:  []byte("abc"),
			limit:    0,
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GetMatches(tt.data, tt.pattern, tt.limit)
			if len(result) != len(tt.expected) {
				t.Errorf("GetMatches() returned %d matches, expected %d", len(result), len(tt.expected))
				return
			}
			for i := range result {
				if result[i] != tt.expected[i] {
					t.Errorf("GetMatches()[%d] = %v, expected %v", i, result[i], tt.expected[i])
				}
			}
		})
	}
}
