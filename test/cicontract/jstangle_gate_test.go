package cicontract

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// jstangleInstall marks the install lines that prepare the jstangle helper's
// dependencies. Other tools in the Makefile run a plain `bun install`.
const jstangleInstall = "bun install --linker isolated"

func readRepoFile(t *testing.T, elem ...string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{repoRoot(t)}, elem...)...))
	if err != nil {
		t.Fatalf("read %s: %v", filepath.Join(elem...), err)
	}
	return string(data)
}

// makeTarget returns the prerequisites and the recipe of a Makefile target.
// The recipe is the run of TAB-indented lines directly after the target line.
func makeTarget(makefile, name string) (prereqs, recipe []string, ok bool) {
	lines := strings.Split(makefile, "\n")
	for i, line := range lines {
		rest, found := strings.CutPrefix(line, name+":")
		if !found {
			continue
		}
		for _, next := range lines[i+1:] {
			if !strings.HasPrefix(next, "\t") {
				break
			}
			recipe = append(recipe, next)
		}
		return strings.Fields(rest), recipe, true
	}
	return nil, nil, false
}

// The jstangle helper embedded in a release is a Bun runtime plus the bundle.
// A release must not embed one built from a tree that fails its own checks, or
// by a Bun and dependency set other than the pinned ones.
func TestJstangleReleaseGateWiring(t *testing.T) {
	_, err := os.Stat(filepath.Join(repoRoot(t), "platform", "jstangle", "package.json"))
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("platform/jstangle is not in this checkout")
	}
	if err != nil {
		t.Fatalf("stat platform/jstangle/package.json: %v", err)
	}
	makefile := readRepoFile(t, "Makefile")

	t.Run("release gate runs the TypeScript checks first", func(t *testing.T) {
		prereqs, _, ok := makeTarget(makefile, "ensure-jstangle-dist")
		if !ok {
			t.Fatal("Makefile has no ensure-jstangle-dist: target")
		}
		if !slices.Contains(prereqs, "verify-jstangle") {
			t.Errorf("ensure-jstangle-dist must depend on verify-jstangle, prerequisites: %v", prereqs)
		}
	})

	t.Run("release gate runs the corpus golden", func(t *testing.T) {
		_, recipe, ok := makeTarget(makefile, "ensure-jstangle-dist")
		if !ok {
			t.Fatal("Makefile has no ensure-jstangle-dist: target")
		}
		if !strings.Contains(strings.Join(recipe, "\n"), "verify-jstangle-corpus") {
			t.Error("the ensure-jstangle-dist recipe must run verify-jstangle-corpus")
		}
	})

	t.Run("verify targets exist", func(t *testing.T) {
		for _, target := range []string{"verify-jstangle", "verify-jstangle-corpus"} {
			if _, _, ok := makeTarget(makefile, target); !ok {
				t.Errorf("Makefile has no %s: target", target)
			}
		}
	})

	t.Run("installs are frozen", func(t *testing.T) {
		files := map[string]string{
			"Makefile":                 makefile,
			".github/workflows/ci.yml": readRepoFile(t, ".github", "workflows", "ci.yml"),
		}
		for name, content := range files {
			installs := 0
			for i, line := range strings.Split(content, "\n") {
				if !strings.Contains(line, jstangleInstall) {
					continue
				}
				installs++
				if !strings.Contains(line, "--frozen-lockfile") {
					t.Errorf("%s:%d installs jstangle dependencies without --frozen-lockfile: %s", name, i+1, strings.TrimSpace(line))
				}
			}
			if installs == 0 {
				t.Errorf("%s has no `%s` line; this check no longer covers the jstangle install", name, jstangleInstall)
			}
		}
	})

	t.Run("bun version is pinned", func(t *testing.T) {
		pin := readRepoFile(t, "platform", "jstangle", ".bun-version")
		if !regexp.MustCompile(`^\d+\.\d+\.\d+\n?$`).MatchString(pin) {
			t.Errorf("platform/jstangle/.bun-version must hold one exact version such as 1.4.5, has %q", pin)
		}
	})

	t.Run("CI installs the pinned bun", func(t *testing.T) {
		action := readRepoFile(t, ".github", "actions", "setup-vigolium", "action.yml")
		const want = "bun-version-file: platform/jstangle/.bun-version"
		if !strings.Contains(action, want) {
			t.Errorf("setup-vigolium/action.yml must set `%s` on the setup-bun step", want)
		}
	})
}
