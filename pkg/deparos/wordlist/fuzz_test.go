package wordlist

import (
	"context"
	"testing"
)

func FuzzExtractBytes(f *testing.F) {
	for _, s := range [][2]string{
		{"text/html", "<title>a b</title><script>var x='/a/b'</script><!-- c"},
		{"application/json", `{"a":{"b":["c",1e999]},"\ud800":null}`},
		{"application/javascript", "/* a */ `x${`y${z}`}` '\\u{110000}' \"\\x4"},
		{"text/css", "/* a .b{c:url(d)} @media"},
		{"", "\xff\u023a\u212a camelCaseHTTPServer_snake-1.2"},
	} {
		f.Add(s[0], []byte(s[1]))
	}
	cfg := DefaultConfig()
	f.Fuzz(func(t *testing.T, contentType string, body []byte) {
		if len(body) > 1<<15 {
			return
		}
		_ = NewExtractor(cfg).ExtractBytes(context.Background(), body, contentType, func(tok *Token) {
			if tok == nil {
				t.Fatal("nil token")
			}
		})
	})
}
