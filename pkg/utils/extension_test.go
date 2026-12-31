package utils

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

var extensionPattern = regexp.MustCompile(`\.([0-9a-zA-Z]+)(\?|#|$)`)

func extensionByRegexp(p string) string {
	if m := extensionPattern.FindStringSubmatch(p); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

func TestGetExtensionOfPath(t *testing.T) {
	for _, p := range []string{"", "/", "/a", "/a.js", "/a.b/c", "/a.b/c.PNG", "/a.tar.gz", "/a.", "/a..js", "/a.js/", "/a.js?x=1.css",
		"/a.js#x", "/a.é", "/.git", "/v1.2/x.min.js", "https://a.test", "https://a.test/x.php?y", "/a.b-c.css", "/a.js;v=1", "/a.\n"} {
		assert.Equal(t, extensionByRegexp(p), GetExtensionOfPath(p), "%q", p)
	}
}

func FuzzGetExtensionOfPath(f *testing.F) {
	f.Add("/a.b/c.tar.gz?x.y#z")
	f.Fuzz(func(t *testing.T, p string) {
		if want, got := extensionByRegexp(p), GetExtensionOfPath(p); want != got {
			t.Errorf("%q: %q, want %q", p, got, want)
		}
	})
}
