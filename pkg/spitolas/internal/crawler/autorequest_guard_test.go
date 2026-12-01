package crawler

import (
	"slices"
	"strings"
	"testing"

	"github.com/grafana/sobek"

	"github.com/vigolium/vigolium/pkg/spitolas/internal/action"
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
	if got := c.withoutDeniedRequests(in, action.PageURLOnce(nil)); !slices.Equal(got, want) {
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

// TestPrimerScriptsParse: the two primer scripts that report a control's label
// only run in a browser, where a syntax error (a duplicated const, say) would
// silently disable the primer. Parsing them here catches that, and the shape
// checks pin what the Go side decodes.
func TestPrimerScriptsParse(t *testing.T) {
	for name, script := range map[string]string{
		"anchorLinkDiscoverScript": anchorLinkDiscoverScript,
		"getFormSubmitURLsScript":  getFormSubmitURLsScript,
	} {
		if _, err := sobek.Compile(name, script, false); err != nil {
			t.Errorf("%s does not parse: %v", name, err)
		}
		if !strings.Contains(script, "label:") {
			t.Errorf("%s must report each control's label", name)
		}
		if strings.Contains(script, "`") {
			t.Errorf("%s contains a backtick; it is embedded as a Go raw string", name)
		}
	}
	if n := strings.Count(getFormSubmitURLsScript, "const type"); n != 1 {
		t.Errorf("getFormSubmitURLsScript declares const type %d times, want 1", n)
	}
}

// TestParseLabelledURLs: a primer result decodes into href/label pairs, and
// anything that is not such an array yields nothing.
func TestParseLabelledURLs(t *testing.T) {
	got := parseLabelledURLs(`[{"href":"https://app.example.com/a?x=1","label":"Open"},{"href":"https://app.example.com/b?y=2","label":""}]`)
	want := []labelledURL{
		{Href: "https://app.example.com/a?x=1", Label: "Open"},
		{Href: "https://app.example.com/b?y=2", Label: ""},
	}
	if !slices.Equal(got, want) {
		t.Errorf("parseLabelledURLs = %+v, want %+v", got, want)
	}
	for _, in := range []string{"[]", "", "not json"} {
		if got := parseLabelledURLs(in); len(got) != 0 {
			t.Errorf("parseLabelledURLs(%q) = %+v, want nothing", in, got)
		}
	}
}

// TestUndeniedLinksUsesTheLabel: a primed link is judged by what it reads as
// on the page as well as by its URL, and each refusal is counted with the
// refused clicks.
func TestUndeniedLinksUsesTheLabel(t *testing.T) {
	c := newGuardTestCrawler(t, nil)
	links := []labelledURL{
		{Href: "https://app.example.com/catalog?category=Books", Label: "Books"},
		{Href: "https://app.example.com/item?id=7", Label: "Delete"},
		{Href: "https://app.example.com/index.php?action=logout", Label: "Account"},
		{Href: "https://app.example.com/export?fmt=csv", Label: ""},
	}
	want := []string{"https://app.example.com/catalog?category=Books", "https://app.example.com/export?fmt=csv"}
	if got := c.undeniedLinks(links, action.PageURLOnce(nil)); !slices.Equal(got, want) {
		t.Errorf("kept %v, want %v", got, want)
	}
	if n := c.extractor.SkippedDestructive(); n != 2 {
		t.Errorf("SkippedDestructive = %d, want 2", n)
	}
}
