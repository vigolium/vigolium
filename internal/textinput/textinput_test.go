package textinput

import (
	"io"
	"strings"
	"testing"
	"unicode/utf16"
)

// encodeUTF16 encodes s as UTF-16 in the given byte order, prefixed by the
// matching byte-order mark when bom is set.
func encodeUTF16(s string, bigEndian, bom bool) string {
	var b []byte
	if bom {
		if bigEndian {
			b = append(b, 0xFE, 0xFF)
		} else {
			b = append(b, 0xFF, 0xFE)
		}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		if bigEndian {
			b = append(b, byte(u>>8), byte(u))
		} else {
			b = append(b, byte(u), byte(u>>8))
		}
	}
	return string(b)
}

func TestNewReaderAndString(t *testing.T) {
	const crlfList = "https://a.example\r\nhttps://b.example\r\n"
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"one byte", "a", "a"},
		{"two bytes", "ab", "ab"},
		{"plain list", "https://a.example\n# c\n", "https://a.example\n# c\n"},
		{"UTF-8 BOM", "\xef\xbb\xbfhttps://a.example\n", "https://a.example\n"},
		{"UTF-8 BOM only", "\xef\xbb\xbf", ""},
		{"UTF-16LE with BOM", encodeUTF16(crlfList, false, true), crlfList},
		{"UTF-16BE with BOM", encodeUTF16("https://a.example\n", true, true), "https://a.example\n"},
		{"invalid UTF-8 kept", "a\xff\xfeb\n", "a\xff\xfeb\n"},
		{"BOM not at the start kept", "x\xef\xbb\xbfy", "x\xef\xbb\xbfy"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := io.ReadAll(NewReader(strings.NewReader(tc.in)))
			if err != nil {
				t.Fatalf("NewReader: %v", err)
			}
			if string(got) != tc.want {
				t.Errorf("NewReader = %q, want %q", got, tc.want)
			}
			if s := String(tc.in); s != tc.want {
				t.Errorf("String = %q, want %q", s, tc.want)
			}
		})
	}
}

func TestNewReaderLargeInput(t *testing.T) {
	want := strings.Repeat("https://a.example/path\n", 20000)
	got, err := io.ReadAll(NewReader(strings.NewReader("\xef\xbb\xbf" + want)))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	if string(got) != want {
		t.Errorf("read back %d bytes, want %d", len(got), len(want))
	}
}
