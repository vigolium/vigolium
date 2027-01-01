package textutil

import (
	"strings"
	"testing"
)

func FuzzIndexFoldASCII(f *testing.F) {
	for _, s := range []string{"", "url=", "0; URL=x", "\u023a\u023aUrl=", "\xff\xffurl=", "\u212aurl", "uurl="} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		const needle = "url="
		want := -1
		for i := 0; i+len(needle) <= len(s); i++ {
			if strings.EqualFold(s[i:i+len(needle)], needle) {
				want = i
				break
			}
		}
		if got := IndexFoldASCII(s, needle); got != want {
			t.Fatalf("IndexFoldASCII(%q) = %d, want %d", s, got, want)
		}
		if got := IndexFoldASCII([]byte(s), needle); got != want {
			t.Fatalf("IndexFoldASCII([]byte(%q)) = %d, want %d", s, got, want)
		}
	})
}
