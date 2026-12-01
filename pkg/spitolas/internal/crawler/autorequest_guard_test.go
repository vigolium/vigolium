package crawler

import (
	"slices"
	"testing"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/config"
)

// newGuardTestCrawler builds a crawler for https://app.example.com/ after
// mutate (nil for the defaults) has adjusted its configuration.
func newGuardTestCrawler(t *testing.T, mutate func(*config.Config)) *Crawler {
	t.Helper()
	cfg, err := config.New("https://app.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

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

// TestSeedsPassTheDestructiveGuard is the regression test for seed
// navigations: a location from robots.txt, the sitemap or a popup is opened
// with the session attached, so one that reads as destructive is refused before
// the browser navigates to it, and counted with the refused clicks.
func TestSeedsPassTheDestructiveGuard(t *testing.T) {
	c := newGuardTestCrawler(t, nil)
	in := []string{
		"https://app.example.com/account",
		"https://app.example.com/logout",
		"https://app.example.com/user/delete/7",
		"https://app.example.com/#/logout",
		"https://app.example.com/?action=sign+out",
		"https://app.example.com/reports",
	}
	orig := slices.Clone(in)
	want := []string{"https://app.example.com/account", "https://app.example.com/reports"}
	if got := c.withoutDeniedRequests(in, pageURLFunc(nil)); !slices.Equal(got, want) {
		t.Errorf("kept %v, want %v", got, want)
	}
	if n := c.extractor.SkippedDestructive(); n != 4 {
		t.Errorf("SkippedDestructive = %d, want 4", n)
	}
	if !slices.Equal(in, orig) {
		t.Error("the caller's slice was modified")
	}
}

// TestExtraSeedsPassTheDestructiveGuard: a client route the target's own
// JavaScript declares ("/logout" is one in most single-page apps) is not
// admitted as a seed.
func TestExtraSeedsPassTheDestructiveGuard(t *testing.T) {
	c := newGuardTestCrawler(t, func(cfg *config.Config) {
		cfg.ExtraSeeds = []config.ExtraSeed{{URL: "/logout"}, {URL: "/settings"}}
	})
	want := []string{"https://app.example.com/settings"}
	if got := c.extraSeedURLs(nil, nil); !slices.Equal(got, want) {
		t.Errorf("extra seeds = %v, want %v", got, want)
	}
	if n := c.extractor.SkippedDestructive(); n != 1 {
		t.Errorf("SkippedDestructive = %d, want 1", n)
	}
}
