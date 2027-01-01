package cli

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/internal/doclex"
	"github.com/vigolium/vigolium/pkg/jsext"
)

// The doc-command tests cover commands in runnable fences. These cover what an
// operator or an agent also copies: links, repository paths, config YAML, the
// extension API, the environment variable table and the README command list.

const docRepoRoot = "../.."

// driftDocs is every maintained markdown file, keyed by repo-relative path:
// the contributor files, docs/, the skill bundle, the olium runtime's embedded
// skills and package READMEs. Fixtures, vendored trees and the changelog (which
// describes the past) are left out.
func driftDocs(t *testing.T) map[string]string {
	t.Helper()
	for _, name := range driftRootDocs {
		if _, err := os.Stat(filepath.Join(docRepoRoot, name)); err != nil {
			t.Skipf("%s is not in this checkout", name)
		}
	}
	docs, err := loadDriftDocs()
	if err != nil {
		t.Fatal(err)
	}
	return docs
}

var driftRootDocs = []string{"README.md", "HACKING.md", "SECURITY.md", "CLAUDE.md"}

// loadDriftDocs reads the files once for every test here, which only read the map.
var loadDriftDocs = sync.OnceValues(func() (map[string]string, error) {
	out := map[string]string{}
	add := func(p string) error {
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(docRepoRoot, p)
		out[filepath.ToSlash(rel)] = string(data)
		return nil
	}
	for _, name := range driftRootDocs {
		if err := add(filepath.Join(docRepoRoot, name)); err != nil {
			return nil, err
		}
	}
	for _, dir := range []string{"docs", "public/skills", "internal/resources/olium/skills", "pkg"} {
		err := filepath.WalkDir(filepath.Join(docRepoRoot, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			// docs/planning is git-ignored: local notes, not documentation.
			if d.IsDir() && (d.Name() == "testdata" || d.Name() == "node_modules" || d.Name() == "planning") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".md") || (dir == "pkg" && d.Name() != "README.md") {
				return nil
			}
			return add(p)
		})
		if err != nil {
			return nil, fmt.Errorf("walk %s: %w", dir, err)
		}
	}
	return out, nil
})

var (
	mdHeading    = regexp.MustCompile(`^#{1,6}\s+(.*?)\s*#*\s*$`)
	mdLink       = regexp.MustCompile(`\]\(([^)\s]+)`)
	mdLinkText   = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	mdCodeSpan   = regexp.MustCompile("`([^`]*)`")
	htmlRef      = regexp.MustCompile(`(?:src|href)="([^"]+)"`)
	htmlAnchor   = regexp.MustCompile(`(?:id|name)="([^"]+)"`)
	externalLink = regexp.MustCompile(`^(?:[a-z][a-z0-9+.-]*:|//)`)
)

// headingSlug is GitHub's anchor for a heading: lowercase, punctuation dropped,
// each space a hyphen (so " — " leaves two).
func headingSlug(h string) string {
	h = mdLinkText.ReplaceAllString(h, "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(strings.ReplaceAll(h, "`", "")) {
		switch {
		case r == ' ' || r == '-':
			b.WriteByte('-')
		case r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

func docAnchors(body string) map[string]bool {
	_, prose := doclex.Fences(body)
	out, seen := map[string]bool{}, map[string]int{}
	for n := 1; n <= strings.Count(body, "\n")+1; n++ {
		line := prose[n]
		if m := mdHeading.FindStringSubmatch(line); m != nil {
			slug := headingSlug(m[1])
			if c := seen[slug]; c > 0 {
				out[slug+"-"+itoa(int64(c))] = true
			} else {
				out[slug] = true
			}
			seen[slug]++
		}
		for _, m := range htmlAnchor.FindAllStringSubmatch(line, -1) {
			out[m[1]] = true
		}
	}
	return out
}

func TestDocLinksResolve(t *testing.T) {
	docs := driftDocs(t)
	anchors := map[string]map[string]bool{}
	checked := 0
	for _, name := range sortedMapKeys(docs) {
		_, prose := doclex.Fences(docs[name])
		for line, text := range prose {
			text = mdCodeSpan.ReplaceAllString(text, "``")
			for _, m := range append(mdLink.FindAllStringSubmatch(text, -1), htmlRef.FindAllStringSubmatch(text, -1)...) {
				target := m[1]
				if externalLink.MatchString(target) {
					continue
				}
				checked++
				file, anchor, _ := strings.Cut(target, "#")
				rel := name
				if file != "" {
					rel = path.Join(path.Dir(name), file)
				}
				if _, err := os.Stat(filepath.Join(docRepoRoot, rel)); err != nil {
					t.Errorf("%s:%d: link %q points to a missing file", name, line, target)
					continue
				}
				if anchor == "" || !strings.HasSuffix(rel, ".md") {
					continue
				}
				if anchors[rel] == nil {
					target, ok := docs[rel]
					if !ok { // a link to markdown outside the maintained set
						data, err := os.ReadFile(filepath.Join(docRepoRoot, rel))
						if err != nil {
							t.Fatal(err)
						}
						target = string(data)
					}
					anchors[rel] = docAnchors(target)
				}
				if !anchors[rel][anchor] {
					t.Errorf("%s:%d: link %q names no heading in %s", name, line, target, rel)
				}
			}
		}
	}
	if checked < 100 {
		t.Fatalf("only %d relative links found; the extraction is broken", checked)
	}
}

// docPathAllowlist are repository paths a doc names on purpose although a
// checkout does not hold them.
var docPathAllowlist = map[string]string{
	"pkg/modules/active/my_check/":                "the module the walkthrough creates",
	"pkg/audit/bin/_bin/vigolium-audit.zst":       "built by make ensure-audit",
	"internal/resources/deparos/jstangle/":        "built by make ensure-jstangle",
	"test/benchmark/coverage-report.md":           "written by a benchmark target",
	"test/testdata/vulnerable-apps/my-nextjs-app": "the app the walkthrough adds",
}

var docRepoPath = regexp.MustCompile(`^(?:pkg|cmd|internal|public|docs|test)/[\w./-]+$`)

// A code span that is nothing but a repository path must exist. `pkg/a/b.Func`
// names a symbol: the package directory is what is checked.
func TestDocPathsExist(t *testing.T) {
	docs := driftDocs(t)
	checked := 0
	for _, name := range sortedMapKeys(docs) {
		_, prose := doclex.Fences(docs[name])
		for line, text := range prose {
			// A linked span belongs to the link's own repository.
			for _, m := range mdCodeSpan.FindAllStringSubmatch(mdLinkText.ReplaceAllString(text, ""), -1) {
				p := m[1]
				if !docRepoPath.MatchString(p) || docPathAllowlist[p] != "" {
					continue
				}
				checked++
				if _, err := os.Stat(filepath.Join(docRepoRoot, p)); err == nil {
					continue
				}
				if dir, sym, ok := strings.Cut(path.Base(p), "."); ok && sym != "" && unicode.IsUpper(rune(sym[0])) {
					if _, err := os.Stat(filepath.Join(docRepoRoot, path.Dir(p), dir)); err == nil {
						continue
					}
				}
				t.Errorf("%s:%d: `%s` does not exist (fix the path, or add it to docPathAllowlist with why)", name, line, p)
			}
		}
	}
	if checked < 100 {
		t.Fatalf("only %d repository paths found; the extraction is broken", checked)
	}
}

// topLevelSettings is the set of top-level config keys.
var topLevelSettings = sync.OnceValue(func() map[string]bool {
	top := map[string]bool{}
	for _, e := range config.SettingEntries(nil) {
		key, _, _ := strings.Cut(e.Key, ".")
		top[key] = true
	}
	return top
})

// settingsFences returns the YAML fences of body that show vigolium config:
// a mapping with at least one top-level settings key.
func settingsFences(body string) map[int]map[string]any {
	top := topLevelSettings()
	out := map[int]map[string]any{}
	fences, _ := doclex.Fences(body)
	for _, f := range fences {
		lang, _, _ := strings.Cut(f.Info, " ")
		if f.Skip || (lang != "yaml" && lang != "yml") {
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(strings.Join(f.Body, "\n")), &doc); err != nil {
			continue // a list, a multi-document file or an elided excerpt
		}
		if doc["id"] != nil {
			continue // an extension manifest shares some key names
		}
		for k := range doc {
			if top[k] {
				out[f.Line] = doc
				break
			}
		}
	}
	return out
}

func TestDocConfigKeysExist(t *testing.T) {
	if checked := checkDocConfigKeys(t, driftDocs(t)); checked < 20 {
		t.Fatalf("only %d config examples found; the extraction is broken", checked)
	}
}

func checkDocConfigKeys(t *testing.T, docs map[string]string) (checked int) {
	t.Helper()
	for _, name := range sortedMapKeys(docs) {
		for line, doc := range settingsFences(docs[name]) {
			checked++
			raw, err := yaml.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			for _, issue := range config.UnknownKeyIssues(name, string(raw), &config.Settings{}) {
				t.Errorf("%s:%d: config example: %s", name, line, issue.Message)
			}
		}
	}
	return checked
}

// docConfigIllustrative are keys docs/configuration.md shows with a value other
// than the shipped one, on purpose.
var docConfigIllustrative = map[string]string{
	"database.postgres.password":   "interpolation example",
	"server.auth_api_key":          "generated per install",
	"oast.oast_url":                "example endpoint",
	"notify.enabled":               "webhook example",
	"notify.provider":              "webhook example",
	"notify.webhook.url":           "webhook example",
	"notify.webhook.authorization": "webhook example",
}

// docs/configuration.md says its examples show the generated config file's
// values, so a key both set must agree.
func TestDocConfigValuesMatchShippedConfig(t *testing.T) {
	const name = "docs/configuration.md"
	body, ok := driftDocs(t)[name]
	if !ok {
		t.Skip(name + " is not in this checkout")
	}
	raw, err := os.ReadFile(filepath.Join(docRepoRoot, "public/vigolium-configs.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var shipped map[string]any
	if err := yaml.Unmarshal(raw, &shipped); err != nil {
		t.Fatal(err)
	}
	checked := 0
	var compare func(line int, prefix string, doc, ship map[string]any)
	compare = func(line int, prefix string, doc, ship map[string]any) {
		for k, dv := range doc {
			sv, set := ship[k]
			if !set || sv == nil || dv == nil {
				continue
			}
			key := prefix + k
			dm, dIsMap := dv.(map[string]any)
			sm, sIsMap := sv.(map[string]any)
			if dIsMap && sIsMap {
				compare(line, key+".", dm, sm)
				continue
			}
			if _, isList := dv.([]any); isList || dIsMap || sIsMap || docConfigIllustrative[key] != "" {
				continue
			}
			if strings.HasPrefix(yamlScalar(sv), "${") {
				continue // shipped as an environment reference
			}
			checked++
			if yamlScalar(dv) != yamlScalar(sv) {
				t.Errorf("%s:%d: %s is shown as %s; the generated config ships %s", name, line, key, yamlScalar(dv), yamlScalar(sv))
			}
		}
	}
	for line, doc := range settingsFences(body) {
		compare(line, "", doc, shipped)
	}
	if checked < 50 {
		t.Fatalf("only %d config values compared; the extraction is broken", checked)
	}
}

func yamlScalar(v any) string {
	if f, ok := v.(float64); ok && f == float64(int(f)) {
		v = int(f) // 1.0 and 1 are one value
	}
	out, _ := yaml.Marshal(v)
	return strings.TrimSpace(string(out))
}

var (
	jsAPICall     = regexp.MustCompile(`\bvigolium((?:\.\w+)+)\(`)
	jsConsoleCall = regexp.MustCompile(`\bconsole\.\w+\s*\(`)
)

// Every vigolium.* call in the docs and embedded skills exists in the engine,
// and no example calls console, which the engine does not define.
func TestDocExtensionAPIExists(t *testing.T) {
	if checked := checkDocExtensionAPI(t, driftDocs(t)); checked < 100 {
		t.Fatalf("only %d extension API calls found; the extraction is broken", checked)
	}
}

func checkDocExtensionAPI(t *testing.T, docs map[string]string) (checked int) {
	t.Helper()
	known := map[string]bool{}
	for _, f := range jsext.APIRegistry() {
		known[f.FullName()] = true
	}
	for _, name := range sortedMapKeys(docs) {
		for i, line := range strings.Split(docs[name], "\n") {
			for _, m := range jsAPICall.FindAllStringSubmatch(line, -1) {
				checked++
				if full := "vigolium" + m[1]; !known[full] {
					t.Errorf("%s:%d: %s() is not in the extension API (`vigolium ext docs`)", name, i+1, full)
				}
			}
			if strings.Contains(line, "vigolium js ") && jsConsoleCall.MatchString(line) {
				t.Errorf("%s:%d: `vigolium js` example calls console, which the engine does not define", name, i+1)
			}
		}
		fences, _ := doclex.Fences(docs[name])
		for _, f := range fences {
			lang, _, _ := strings.Cut(f.Info, " ")
			if f.Skip || (lang != "js" && lang != "javascript") {
				continue
			}
			for i, line := range f.Body {
				if jsConsoleCall.MatchString(line) {
					t.Errorf("%s:%d: example calls console, which the engine does not define", name, f.Line+i)
				}
			}
		}
	}
	return checked
}

func TestConfigurationDocListsEveryEnvVar(t *testing.T) {
	const name = "docs/configuration.md"
	body := driftDocs(t)[name]
	_, section, found := strings.Cut(body, "\n## Environment Variables\n")
	if !found {
		t.Fatalf("%s has no Environment Variables section", name)
	}
	section, _, _ = strings.Cut(section, "\n### ")
	for _, v := range config.EnvRegistry {
		if !strings.Contains(section, "| `"+v.Name+"` |") {
			t.Errorf("%s: no row for %s (%s)", name, v.Name, v.Description)
		}
	}
}

// The README command list names every visible top-level command.
func TestReadmeListsEveryCommand(t *testing.T) {
	prepareCommandTree(rootCmd)
	body := driftDocs(t)["README.md"]
	_, section, found := strings.Cut(body, "\n### Commands\n")
	if !found {
		t.Fatal("README.md has no Commands section")
	}
	section, _, _ = strings.Cut(section, "\n### ")
	words := map[string]bool{}
	for _, w := range strings.FieldsFunc(section, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("|`,():", r)
	}) {
		words[w] = true
	}
	for _, c := range rootCmd.Commands() {
		if c.Hidden || c.Name() == "help" || c.Name() == "completion" {
			continue
		}
		if !words[c.Name()] {
			t.Errorf("README.md command list omits `vigolium %s` (%s)", c.Name(), c.Short)
		}
	}
}

func TestHeadingSlugMatchesGitHub(t *testing.T) {
	for in, want := range map[string]string{
		"1. Olium agent — the engine":         "1-olium-agent--the-engine",
		"`oast` and [links](x.md)":            "oast-and-links",
		"POST /api/scans/run — Run":           "post-apiscansrun--run",
		"Local models (Ollama, LM Studio, …)": "local-models-ollama-lm-studio-",
	} {
		if got := headingSlug(in); got != want {
			t.Errorf("headingSlug(%q) = %q, want %q", in, got, want)
		}
	}
}
