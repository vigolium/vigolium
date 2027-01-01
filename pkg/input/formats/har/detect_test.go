package har

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsHARAcceptsAnArchiveHead(t *testing.T) {
	head := `{"log":{"version":"1.2","creator":{"name":"WebInspector","version":"537.36"},"pages":[],"entries":[`
	assert.True(t, IsHAR([]byte(head)))
	assert.True(t, IsHAR([]byte("\xef\xbb\xbf"+head)), "a UTF-8 BOM must not defeat the sniff")
	assert.True(t, IsHAR([]byte("\n  "+head)))
}

// The sniff displaces the URL-list parser, so anything that is not clearly a
// HAR has to fall through to it.
func TestIsHARRejectsEverythingElse(t *testing.T) {
	for name, data := range map[string]string{
		"url list":        "https://example.com/a\nhttps://example.com/b\n",
		"json array":      `[{"log":{"version":"1.2","entries":[]}}]`,
		"burp scope":      `{"target":{"scope":{"include":[{"host":"example.com"}]}}}`,
		"openapi":         `{"openapi":"3.0.0","info":{"title":"x","version":"1"}}`,
		"empty":           "",
		"log without ver": `{"log":{"entries":[]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			assert.False(t, IsHAR([]byte(data)))
		})
	}
}
