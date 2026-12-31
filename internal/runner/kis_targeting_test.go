package runner

import (
	"fmt"
	"slices"
	"testing"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/database"
	"github.com/vigolium/vigolium/pkg/output"
	"github.com/vigolium/vigolium/pkg/types"
)

func TestBuildKnownIssueScanTargetSets_RankedAndCapped(t *testing.T) {
	var paths []database.PathTarget
	add := func(p string) {
		paths = append(paths, database.PathTarget{Scheme: "https", Hostname: "app.test", Port: 443, Path: p})
	}
	add("/")
	for i := 0; i < 5; i++ {
		add(fmt.Sprintf("/api/v1/item%d", i)) // /api/v1/ x5
	}
	add("/api/x") // /api/ x1
	for i := 0; i < 30; i++ {
		add(fmt.Sprintf("/d%02d/page", i)) // 30 single-path dirs
	}
	origins, prefixes := buildKnownIssueScanTargetSets(paths, 20)
	if !slices.Equal(origins, []string{"https://app.test"}) {
		t.Fatalf("origins = %v", origins)
	}
	if len(prefixes) != 20 {
		t.Fatalf("prefixes = %d, want capped at 20", len(prefixes))
	}
	if prefixes[0] != "https://app.test/api/v1" {
		t.Fatalf("densest prefix must rank first, got %v", prefixes[:3])
	}
	// /api/ (depth 1) beats the depth-1 single-path dirs only lexically; it must
	// be present since ties break shallow-first then lexical.
	if !slices.Contains(prefixes, "https://app.test/api") {
		t.Fatalf("missing /api prefix: %v", prefixes)
	}
}

func TestTechExcludeTags(t *testing.T) {
	if got := techExcludeTags(map[string][]string{"a": {"wordpress"}, "b": nil}); got != nil {
		t.Fatalf("an unknown host must disable narrowing, got %v", got)
	}
	got := techExcludeTags(map[string][]string{"a": {"wordpress", "nginx"}, "b": {"spring-boot"}})
	if slices.Contains(got, "wordpress") || slices.Contains(got, "springboot") {
		t.Fatalf("detected products must stay: %v", got)
	}
	if !slices.Contains(got, "joomla") || !slices.Contains(got, "jenkins") {
		t.Fatalf("absent products must be excluded: %v", got)
	}
}

func TestNativeDuplicateIndex(t *testing.T) {
	idx := newNativeDuplicateIndex([]*database.Finding{
		{Hostname: "app.test", ModuleID: "log4shell_probe", ModuleName: "Log4Shell (CVE-2021-44228)", URL: "https://app.test/"},
		{Hostname: "app.test", ModuleID: "sensitive_file_discovery", URL: "https://app.test/.git/config", Tags: []string{"file-exposure"}},
		{Hostname: "app.test", ModuleID: "CVE-2020-0001", FindingSource: database.FindingSourceKnownIssueScan, URL: "https://app.test/"},
	})
	cases := []struct {
		ev   output.ResultEvent
		want bool
	}{
		{output.ResultEvent{ModuleID: "CVE-2021-44228", Matched: "https://app.test/api?x=1"}, true},
		{output.ResultEvent{ModuleID: "CVE-2021-44228", Matched: "https://other.test/"}, false},
		{output.ResultEvent{ModuleID: "git-config", Matched: "https://app.test/.git/config", Info: output.Info{Tags: []string{"exposure", "config"}}}, true},
		{output.ResultEvent{ModuleID: "git-config", Matched: "https://app.test/.git/config"}, false},
		{output.ResultEvent{ModuleID: "CVE-2020-0001", Matched: "https://app.test/"}, false},
	}
	for i, tc := range cases {
		ev := tc.ev
		if got := idx.duplicate(&ev); got != tc.want {
			t.Errorf("case %d (%s %s): duplicate = %v, want %v", i, ev.ModuleID, ev.Matched, got, tc.want)
		}
	}
}

func TestKnownIssueScanTechSelectionConfig(t *testing.T) {
	c := config.DefaultKnownIssueScanConfig()
	if !c.TechSelectionEnabled() {
		t.Fatal("tech selection defaults to auto")
	}
	c.TechSelection = "off"
	if c.TechSelectionEnabled() {
		t.Fatal("off disables tech selection")
	}
	c.TechSelection = "bogus"
	if err := c.Validate(); err == nil {
		t.Fatal("an unknown tech_selection value must fail validation")
	}
}

func TestCollapseGuessedDirectories(t *testing.T) {
	path := func(host, p string, missedGuess bool) database.PathAnswer {
		return database.PathAnswer{PathTarget: database.PathTarget{Scheme: "https", Hostname: host, Port: 443, Path: p}, MissedGuess: missedGuess}
	}
	answers := []database.PathAnswer{
		path("app.test", "/", false),
		path("app.test", "/wp-admin/", true),
		path("app.test", "/actuator/env", true),
		path("app.test", "/actuator/health", true),
		path("app.test", "/api/v1/", true), // named by the operator
		path("app.test", "/api/graphql", true),
		path("app.test", "/docs/swagger.json", true),
		path("app.test", "/docs/intro", false),
		path("app.test", "/swagger/v1/swagger.json", true),
		path("app.test", "/user/login", true), // only a descendant is known
		path("app.test", "/user/js/app.js", false),
		path("app.test", "/user/old/x", true),
		path("guessed.test", "/v1/graphql", true),        // an origin with nothing but guesses
		path("guessed.test", "/docs/swagger.json", true), // known on another origin only
	}
	got := collapseGuessedDirectories(answers, []string{"https://app.test/api/v1/?a=b"})
	origins, prefixes := buildKnownIssueScanTargetSets(got, kisMaxPrefixesPerHost)
	if want := []string{"https://app.test", "https://guessed.test"}; !slices.Equal(origins, want) {
		t.Errorf("origins = %v, want %v", origins, want)
	}
	slices.Sort(prefixes)
	want := []string{"https://app.test/api", "https://app.test/api/v1", "https://app.test/docs",
		"https://app.test/user", "https://app.test/user/js"}
	if !slices.Equal(prefixes, want) {
		t.Errorf("prefixes = %v, want %v", prefixes, want)
	}
}

// Dropping guessed directories must never cost another one its place under the
// per-origin cap: every other prefix probed before is still probed.
func TestCollapseGuessedDirectories_KeepsEveryOtherPrefix(t *testing.T) {
	var answers []database.PathAnswer
	var all []database.PathTarget
	known := map[string]bool{}
	for d := range 60 {
		for f := range d%7 + 1 {
			a := database.PathAnswer{PathTarget: database.PathTarget{Scheme: "https", Hostname: "app.test", Port: 443,
				Path: fmt.Sprintf("/d%02d/f%d", d, f)}, MissedGuess: d%3 == 0 || f > 0}
			answers = append(answers, a)
			all = append(all, a.PathTarget)
			known[fmt.Sprintf("https://app.test/d%02d", d)] = d%3 != 0
		}
	}
	_, before := buildKnownIssueScanTargetSets(all, kisMaxPrefixesPerHost)
	_, after := buildKnownIssueScanTargetSets(collapseGuessedDirectories(answers, nil), kisMaxPrefixesPerHost)
	if len(after) != kisMaxPrefixesPerHost {
		t.Fatalf("prefixes = %d, want the cap filled", len(after))
	}
	for _, p := range before {
		if known[p] && !slices.Contains(after, p) {
			t.Errorf("prefix %s was probed before and is not now", p)
		}
	}
	for _, p := range after {
		if !known[p] {
			t.Errorf("guessed prefix %s survived", p)
		}
	}
}

// Only the fingerprint phase's own 404s drop a prefix. The same answers from a
// crawl or an import, however few, keep theirs.
func TestKnownIssueScanPaths(t *testing.T) {
	repo, _ := newHarvestTestRepo(t)
	ctx := t.Context()
	const project = database.DefaultProjectUUID
	for i, rec := range []struct {
		path, source string
		status       int
	}{
		{"/", "spidering", 200},
		{"/shop/cart", "spidering", 200},
		{"/wp-admin/", "fingerprint", 404},
		{"/actuator/env", "fingerprint", 410},
		{"/manager/html", "fingerprint", 401},
		{"/debug/pprof/", "fingerprint", 0},
		{"/orders/v2/17", "ingest-cli", 404},
		{"/blog/gone", "spidering", 404},
		{"/api/swagger.json", "fingerprint", 404}, // guessed, and captured below
		{"/api/users/9", "burp", 404},
	} {
		_, err := repo.DB().NewInsert().Model(&database.HTTPRecord{UUID: fmt.Sprintf("r%d", i), ProjectUUID: project,
			Scheme: "https", Hostname: "app.test", Port: 443, Method: "GET", Path: rec.path, URL: "https://app.test" + rec.path,
			HTTPVersion: "HTTP/1.1", RequestHash: fmt.Sprint(i), StatusCode: rec.status, Source: rec.source}).Exec(ctx)
		if err != nil {
			t.Fatal(err)
		}
	}
	r := &Runner{options: &types.Options{ProjectUUID: project}, repository: repo}
	paths, err := r.knownIssueScanPaths(ctx, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	_, prefixes := buildKnownIssueScanTargetSets(paths, kisMaxPrefixesPerHost)
	slices.Sort(prefixes)
	want := []string{"https://app.test/api", "https://app.test/api/users", "https://app.test/blog", "https://app.test/debug/pprof",
		"https://app.test/manager", "https://app.test/orders/v2", "https://app.test/shop"}
	if !slices.Equal(prefixes, want) {
		t.Errorf("prefixes = %v, want %v", prefixes, want)
	}
	// Without enrichment the stored paths pass through unchanged.
	paths, err = r.knownIssueScanPaths(ctx, nil, false)
	if err != nil || len(paths) != 10 || !slices.ContainsFunc(paths, func(p database.PathTarget) bool { return p.Path == "/actuator/env" }) {
		t.Errorf("unenriched paths = %v, %v", paths, err)
	}
}
