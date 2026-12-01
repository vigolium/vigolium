package crawler

import (
	"slices"
	"testing"
)

// TestFilterDestructiveURLsReadsQueryAndFragment: the primer URL filter reads
// the whole URL the way a person would, not only its path. "?action=logout"
// ends a session exactly as "/logout" does, an encoded value is still the same
// word, and a single-page app keeps its route in the fragment.
func TestFilterDestructiveURLsReadsQueryAndFragment(t *testing.T) {
	in := []string{
		"https://a.test/catalog?category=Books",
		"https://a.test/index.php?action=logout",
		"https://a.test/item?do=delete&id=7",
		"https://a.test/x?next=log%6Fut",
		"https://a.test/#/logout",
		"https://a.test/search?q=shoes",
	}
	want := []string{"https://a.test/catalog?category=Books", "https://a.test/search?q=shoes"}
	if got := filterDestructiveURLs(in, nil); !slices.Equal(got, want) {
		t.Errorf("kept %v, want %v", got, want)
	}
}
