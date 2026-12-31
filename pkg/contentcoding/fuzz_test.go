package contentcoding

import "testing"

func FuzzDecode(f *testing.F) {
	for _, s := range []string{"", "\x1f\x8b\x08\x00", "\x78\x9c", "\x1b\x00", "\x28\xb5\x2f\xfd\x04\x00", "\x28\xb5\x2f\xfd\xa0\xff\xff\xff\xff"} {
		f.Add([]byte(s))
	}
	const limit = 1 << 16
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, coding := range []string{"gzip", "deflate", "br", "zstd"} {
			if out, err := Decode(coding, body, limit); err == nil && len(out) > limit {
				t.Fatalf("%s: decoded %d bytes past the %d-byte cap", coding, len(out), limit)
			}
		}
	})
}
