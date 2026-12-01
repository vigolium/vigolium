package cli

import (
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeBOMTargetFile writes content to a target file in t.TempDir().
func writeBOMTargetFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "targets.txt")
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

// utf16LEWithBOM encodes s as UTF-16 little-endian behind its byte-order mark,
// as Windows PowerShell 5.1's `>` writes it.
func utf16LEWithBOM(s string) []byte {
	b := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return b
}

var bomTestTargets = []string{"https://a.example", "https://b.example"}

func TestParseTargetFileLines_UTF8BOM(t *testing.T) {
	path := writeBOMTargetFile(t, []byte("\xef\xbb\xbf# my targets\nhttps://a.example\nhttps://b.example\n"))
	lines, err := parseTargetFileLines(path)
	require.NoError(t, err)
	assert.Equal(t, bomTestTargets, lines, "the first-line comment must not become a target")
}

func TestParseTargetFileLines_UTF16(t *testing.T) {
	path := writeBOMTargetFile(t, utf16LEWithBOM("https://a.example\r\n# c\r\nhttps://b.example\r\n"))
	lines, err := parseTargetFileLines(path)
	require.NoError(t, err)
	assert.Equal(t, bomTestTargets, lines)
}

func TestParseTargetFileLines_PlainUnchanged(t *testing.T) {
	path := writeBOMTargetFile(t, []byte("https://a.example\n\n  https://b.example  \n"))
	lines, err := parseTargetFileLines(path)
	require.NoError(t, err)
	assert.Equal(t, bomTestTargets, lines)
}

func TestTargetLinesFrom_BOM(t *testing.T) {
	assert.Equal(t, bomTestTargets, targetLinesFrom("\xef\xbb\xbfhttps://a.example\nhttps://b.example"))
}
