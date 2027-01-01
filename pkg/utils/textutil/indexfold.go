package textutil

// IndexFoldASCII returns the byte offset in s of the first match of needle,
// ignoring ASCII case, or -1. needle must be lowercase ASCII.
//
// Use it instead of strings.Index(strings.ToLower(s), needle) when the offset
// is then applied to s: strings.ToLower changes the byte length of some runes
// ("Ⱥ" grows, the Kelvin sign shrinks) and turns every invalid byte into a
// three-byte U+FFFD, so an offset into the lowered copy can lie past the end
// of s.
func IndexFoldASCII[T ~string | ~[]byte](s T, needle string) int {
	for i := 0; i+len(needle) <= len(s); i++ {
		j := 0
		for j < len(needle) && lowerASCII(s[i+j]) == needle[j] {
			j++
		}
		if j == len(needle) {
			return i
		}
	}
	return -1
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}
