package cicontract

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// markdownLinkTarget captures the target of an inline Markdown link: the text
// between "](" and the closing ")".
var markdownLinkTarget = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// externalLinkPrefixes are the link targets the test does not follow: other
// sites, mail addresses, and anchors inside the same page.
var externalLinkPrefixes = []string{"http://", "https://", "mailto:", "#"}

// TestHackingRelativeLinksResolve checks that every relative link in
// HACKING.md points at a file or directory that exists in the repository. It
// reads local files only and never opens a connection. An anchor after the
// path ("page.md#section") is cut off; only the path is checked.
func TestHackingRelativeLinksResolve(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "HACKING.md"))
	if err != nil {
		t.Fatalf("read HACKING.md: %v", err)
	}

	checked := 0
	for _, m := range markdownLinkTarget.FindAllStringSubmatch(string(raw), -1) {
		target := m[1]
		if isExternalLink(target) {
			continue
		}
		path, _, _ := strings.Cut(target, "#")
		checked++
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(path))); err != nil {
			t.Errorf("HACKING.md links to %q, which does not exist in the repository", path)
		}
	}
	if checked == 0 {
		t.Fatal("no relative link was checked in HACKING.md; the link regex no longer matches its links")
	}
}

func isExternalLink(target string) bool {
	for _, prefix := range externalLinkPrefixes {
		if strings.HasPrefix(target, prefix) {
			return true
		}
	}
	return false
}
