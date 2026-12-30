package modules

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const modulesReferenceDoc = "docs/native-scan/modules-reference.md"

var docCodeSpan = regexp.MustCompile("`([a-z0-9-]+)`")

type docModule struct {
	severity, confidence string
	tags                 []string
}

func registryForDocs() map[string]docModule {
	out := map[string]docModule{}
	for _, m := range GetActiveModules() {
		out[m.ID()] = docModule{m.Severity().String(), m.Confidence().String(), m.Tags()}
	}
	for _, m := range GetPassiveModules() {
		out[m.ID()] = docModule{m.Severity().String(), m.Confidence().String(), m.Tags()}
	}
	return out
}

func readModulesReference(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), modulesReferenceDoc))
	if err != nil {
		t.Skipf("%s is not in this checkout", modulesReferenceDoc)
	}
	return strings.Split(string(data), "\n")
}

// TestModulesReferenceMatchesRegistry: every row of a "Module ID" table names a
// registered module with its current severity and confidence. The tables are a
// selection, so a module without a row is fine.
func TestModulesReferenceMatchesRegistry(t *testing.T) {
	registry := registryForDocs()
	columns := map[string]int{}
	checked := 0
	for i, line := range readModulesReference(t) {
		if !strings.HasPrefix(line, "|") {
			columns = map[string]int{}
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for c := range cells {
			cells[c] = strings.ToLower(strings.Trim(strings.TrimSpace(cells[c]), "`"))
		}
		if cells[0] == "module id" {
			for c, h := range cells {
				columns[h] = c
			}
			continue
		}
		if len(columns) == 0 || strings.Trim(cells[0], ":-") == "" {
			continue
		}
		checked++
		m, ok := registry[cells[0]]
		if !ok {
			t.Errorf("%s:%d: %q is not a registered module", modulesReferenceDoc, i+1, cells[0])
			continue
		}
		for column, want := range map[string]string{"severity": m.severity, "confidence": m.confidence} {
			c, ok := columns[column]
			if ok && c < len(cells) && cells[c] != strings.ToLower(want) {
				t.Errorf("%s:%d: %s %s is documented as %s, the registry says %s", modulesReferenceDoc, i+1, cells[0], column, cells[c], want)
			}
		}
	}
	if checked < 100 {
		t.Fatalf("only %d module rows checked; the table parsing is broken", checked)
	}
}

// TestModulesReferenceListsTaggedModules: the lists the page calls complete
// (hygiene, risk:high) name exactly the modules carrying the tag.
func TestModulesReferenceListsTaggedModules(t *testing.T) {
	registry := registryForDocs()
	lines := readModulesReference(t)
	for _, c := range []struct{ tag, marker string }{
		{"hygiene", "Full list:"},
		{"risk:high", "Current `risk:high` modules:"},
	} {
		var want, got []string
		for id, m := range registry {
			if slices.Contains(m.tags, c.tag) {
				want = append(want, id)
			}
		}
		found := false
		for _, line := range lines {
			_, list, ok := strings.Cut(line, c.marker)
			if !ok {
				continue
			}
			found = true
			for _, m := range docCodeSpan.FindAllStringSubmatch(list, -1) {
				got = append(got, m[1])
			}
		}
		if !found {
			t.Errorf("%s: no %q list", modulesReferenceDoc, c.marker)
			continue
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %s modules listed as %v, the registry has %v", modulesReferenceDoc, c.tag, got, want)
		}
	}
}
