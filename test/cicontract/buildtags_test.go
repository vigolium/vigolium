package cicontract

import (
	"regexp"
	"strings"
	"testing"
)

// The Makefile's SLIM_TAGS keep unused dependency code out of the binary. The
// builds that do not go through the Makefile must pass the same tags, or the
// binary they produce is not the one that was measured and tested.
func TestSlimTagsMatchAcrossBuilds(t *testing.T) {
	m := regexp.MustCompile(`(?m)^SLIM_TAGS=(.+)$`).FindStringSubmatch(readRepoFile(t, "Makefile"))
	if m == nil {
		t.Fatal("Makefile does not set SLIM_TAGS")
	}
	tags := strings.Fields(m[1])

	list := regexp.MustCompile(`(?m)^    tags:\n((?:      - .+\n)+)`).FindStringSubmatch(readRepoFile(t, ".goreleaser.yaml"))
	if list == nil {
		t.Fatal(".goreleaser.yaml sets no build tags")
	}
	if got, want := strings.Fields(strings.ReplaceAll(list[1], "- ", "")), strings.Join(tags, " "); strings.Join(got, " ") != want {
		t.Errorf(".goreleaser.yaml tags are %v, want %s", got, want)
	}

	want := "-tags " + strings.Join(tags, ",") + " "
	for line := range strings.Lines(readRepoFile(t, ".github", "workflows", "ci.yml")) {
		if strings.Contains(line, "go build ") && strings.Contains(line, "./cmd/vigolium") && !strings.Contains(line, want) {
			t.Errorf("ci.yml builds the binary without %q: %s", want, strings.TrimSpace(line))
		}
	}
}
