package sourcemap

import (
	"strings"
	"testing"
)

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"",
		`{"version":3,"sourceRoot":"/r","sources":["a.ts",null,"../../b"],"sourcesContent":["x","\ud800",1],"mappings":"AAAA"}`,
		`{"version":3,"sections":[{"offset":{},"map":{"version":3,"sections":[{"map":{"sources":[1]}}]}}]}`,
		`{"sources":[`,
		"//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ==\n/*# sourceMappingURL=a.js.map */",
		"//# sourceMappingURL=//h:x/%zz",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if doc, err := Parse(body, "http://h/a.js"); err == nil && doc == nil {
			t.Fatal("no document and no error")
		}
		_ = LooksLikeMap(body)
		for _, r := range ExtractReferences(body) {
			_ = r
		}
		_ = CandidatesFor("http://h/a.js?x", func(string) string { return string(body) }, body)
		s := string(body)
		_, _ = ResolveReference("http://h/a.js", s)
		_, _ = DecodeDataURL(s)
		_, _ = SiblingCandidate(s)
		if p := NormalizePath("", s); strings.HasPrefix(p, "../") {
			t.Fatalf("NormalizePath(%q) escapes its root: %q", s, p)
		}
	})
}
