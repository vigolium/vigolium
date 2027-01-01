package cli

import (
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/internal/doclex"
	"github.com/vigolium/vigolium/pkg/modules"
)

// Names a doc mentions in prose rather than in a runnable command: flags,
// environment variables, make targets, module IDs and the Go version. Each
// check takes a document set, so the same ones cover this repository and, when
// DOCS_SITE_DIR names a checkout of github.com/vigolium/docs, the docs site.

// docsSite reads the .md/.mdx pages of the checkout DOCS_SITE_DIR names. The
// changelog (the past) and the pages about Gimorra (another program) are left
// out.
func docsSite(t *testing.T) (root string, pages map[string]string) {
	t.Helper()
	root = os.Getenv("DOCS_SITE_DIR")
	if root == "" {
		t.Skip("set DOCS_SITE_DIR to a checkout of github.com/vigolium/docs to check the docs site")
	}
	pages = map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if ext := path.Ext(p); d.IsDir() || (ext != ".md" && ext != ".mdx") {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		pages[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) < 20 {
		t.Fatalf("only %d pages under DOCS_SITE_DIR=%s", len(pages), root)
	}
	return root, pages
}

// siteProductPages drops the pages that do not describe the current vigolium.
func siteProductPages(pages map[string]string) map[string]string {
	out := map[string]string{}
	for name, body := range pages {
		if name != "others/changelog.mdx" && !strings.HasPrefix(name, "gimorra/") {
			out[name] = body
		}
	}
	return out
}

// docRemoved matches a line that tells the reader a name is gone. Naming a flag
// or a variable there is the point of the line.
var docRemoved = regexp.MustCompile(`(?i)\bremoved\b|\bno longer (?:exposes?|accepts?)\b`)

// docLines calls fn for every line of every document that no `doccheck: skip`
// on the line or the one before it opts out.
func docLines(docs map[string]string, fn func(name string, line int, text string)) {
	for _, name := range sortedMapKeys(docs) {
		prev := ""
		for i, text := range strings.Split(docs[name], "\n") {
			if !strings.Contains(text, "doccheck: skip") && !strings.Contains(prev, "doccheck: skip") {
				fn(name, i+1, text)
			}
			prev = text
		}
	}
}

// docForeignFlags are long flags the docs name that no vigolium command has, and
// why that is right.
var docForeignFlags = map[string]string{
	"capabilities":                   "jstangle",
	"disable-web-security":           "Chrome",
	"ignore-certificate-errors":      "Chrome",
	"allow-running-insecure-content": "Chrome",
	"load-extension":                 "Chrome",
	"use-mock-keychain":              "Chrome",
	"permission-mode":                "claude",
	"stable":                         "arjun",
	"subs":                           "gau",
	"version":                        "Chrome",
	"mutate":                         "never existed on replay; the docs say so",
}

// docFlagSpan is a code span that starts with a flag: `--foo`, `--foo=x`,
// `-f, --foo`, `-f/--foo`.
var docFlagSpan = regexp.MustCompile("^(?:-[a-z](?:, |/| / ))?--([a-z][a-z0-9.-]*)")

// checkDocFlagSpans: a code span that starts with a long flag names a flag some
// command has.
func checkDocFlagSpans(t *testing.T, docs map[string]string) (checked int) {
	t.Helper()
	prepareCommandTree(rootCmd)
	// Looked up per command, not by name: aliases such as --sev and --since
	// exist only in a command's normalize function.
	var sets []*pflag.FlagSet
	walkTree(rootCmd, func(c *cobra.Command) { sets = append(sets, newParseFlagSet(c)) })
	known := func(name string) bool {
		return name == "help" || slices.ContainsFunc(sets, func(fs *pflag.FlagSet) bool { return fs.Lookup(name) != nil })
	}
	for _, name := range sortedMapKeys(docs) {
		_, prose := doclex.Fences(docs[name])
		for line, text := range prose {
			if strings.Contains(text, "doccheck: skip") || strings.Contains(prose[line-1], "doccheck: skip") || docRemoved.MatchString(text) {
				continue
			}
			for _, m := range mdCodeSpan.FindAllStringSubmatch(text, -1) {
				f := docFlagSpan.FindStringSubmatch(m[1])
				if f == nil || strings.HasSuffix(f[1], "-") || docForeignFlags[f[1]] != "" {
					continue
				}
				checked++
				if !known(f[1]) {
					t.Errorf("%s:%d: no command has --%s (fix it, or add it to docForeignFlags with its program)", name, line, f[1])
				}
			}
		}
	}
	return checked
}

// docOtherEnvVars are VIGOLIUM_* names the docs use that the binary does not
// read, and what does.
var docOtherEnvVars = map[string]string{
	"VIGOLIUM_HOME":            "the install scripts",
	"VIGOLIUM_INSTALL_MODE":    "install.sh",
	"VIGOLIUM_PG_DSN":          "pkg/database's Postgres tests",
	"VIGOLIUM_E2E_PI_PROVIDER": "the piolium e2e test",
	"VIGOLIUM_E2E_PI_MODEL":    "the piolium e2e test",
	"VIGOLIUM_E2E_PI_KEEP":     "the piolium e2e test",
	"VIGOLIUM_E2E_PI_TIMEOUT":  "the piolium e2e test",
}

var docEnvVar = regexp.MustCompile(`\bVIGOLIUM_[A-Z0-9_]*`)

func checkDocEnvVars(t *testing.T, docs map[string]string) (checked int) {
	t.Helper()
	docLines(docs, func(name string, line int, text string) {
		if docRemoved.MatchString(text) {
			return
		}
		for _, v := range docEnvVar.FindAllString(text, -1) {
			if v == "VIGOLIUM_" || docOtherEnvVars[v] != "" {
				continue
			}
			checked++
			if !slices.ContainsFunc(config.EnvRegistry, func(e config.EnvVar) bool {
				return e.Name == v || strings.HasSuffix(e.Name, "_") && strings.HasPrefix(v, e.Name)
			}) {
				t.Errorf("%s:%d: %s is not in config.EnvRegistry (fix it, or add it to docOtherEnvVars with what reads it)", name, line, v)
			}
		}
	})
	return checked
}

var (
	makeRule   = regexp.MustCompile(`(?m)^([\w-]+):`)
	docMakeRun = regexp.MustCompile("(?:^|[`;&|(]\\s*|\\$ )make ([a-z][a-z0-9-]*)")
)

func checkDocMakeTargets(t *testing.T, docs map[string]string) (checked int) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(docRepoRoot, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string]bool{}
	for _, m := range makeRule.FindAllStringSubmatch(string(raw), -1) {
		targets[m[1]] = true
	}
	check := func(name string, line int, text string) {
		for _, m := range docMakeRun.FindAllStringSubmatch(text, -1) {
			checked++
			if !targets[m[1]] {
				t.Errorf("%s:%d: the Makefile has no target %q", name, line, m[1])
			}
		}
	}
	for _, name := range sortedMapKeys(docs) {
		fences, prose := doclex.Fences(docs[name])
		for _, f := range fences {
			for i, text := range f.Body {
				check(name, f.Line+i, strings.TrimSpace(text))
			}
		}
		for line, text := range prose {
			for _, m := range mdCodeSpan.FindAllStringSubmatch(text, -1) {
				check(name, line, m[1])
			}
		}
	}
	return checked
}

var docGoVersion = regexp.MustCompile(`\bGo (?:version )?(1\.\d+)\+`)

func checkDocGoVersion(t *testing.T, docs map[string]string) (checked int) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(docRepoRoot, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^go (1\.\d+)`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("go.mod has no go directive")
	}
	docLines(docs, func(name string, line int, text string) {
		for _, g := range docGoVersion.FindAllStringSubmatch(text, -1) {
			checked++
			if g[1] != string(m[1]) {
				t.Errorf("%s:%d: says Go %s+, go.mod needs %s", name, line, g[1], m[1])
			}
		}
	})
	return checked
}

// checkDocModuleSelectors: every -m/--modules value a documented command passes
// selects at least one module.
func checkDocModuleSelectors(t *testing.T, cmds []doclex.Command) (checked int) {
	t.Helper()
	prepareCommandTree(rootCmd)
	for _, c := range cmds {
		cmd, rest, err := rootCmd.Find(c.Argv)
		if err != nil || cmd.DisableFlagParsing || cmd.CommandPath() == "vigolium kit js-beautify" {
			continue // js-beautify's --modules is an output directory
		}
		fset := newParseFlagSet(cmd)
		if fset.Parse(rest) != nil {
			continue
		}
		f := fset.Lookup("modules")
		if f == nil || !f.Changed {
			continue
		}
		for _, v := range docFlagValues(f) {
			_ = docEachItem(v, func(id string) error {
				if id == "all" || strings.HasPrefix(id, "<") {
					return nil
				}
				checked++
				if len(modules.DefaultRegistry.ResolveModulePatterns([]string{id})) == 0 {
					t.Errorf("%s: --modules %q selects no module\n  %s", c.Where(), id, c.Text)
				}
				return nil
			})
		}
	}
	return checked
}

func docSetCommands(docs map[string]string) []doclex.Command {
	var out []doclex.Command
	for _, name := range sortedMapKeys(docs) {
		out = append(out, doclex.Markdown(name, docs[name])...)
	}
	return doclex.Lexed(out)
}

// atLeast fails a check that found almost nothing: its extraction broke.
func atLeast(t *testing.T, what string, got, want int) {
	t.Helper()
	if got < want {
		t.Errorf("only %d %s found; the extraction is broken", got, what)
	}
}

func TestDocNamesExist(t *testing.T) {
	docs := driftDocs(t)
	t.Run("flags", func(t *testing.T) { atLeast(t, "flag spans", checkDocFlagSpans(t, docs), 500) })
	t.Run("env", func(t *testing.T) { atLeast(t, "environment variables", checkDocEnvVars(t, docs), 100) })
	t.Run("make", func(t *testing.T) { atLeast(t, "make targets", checkDocMakeTargets(t, docs), 50) })
	t.Run("go version", func(t *testing.T) { atLeast(t, "Go versions", checkDocGoVersion(t, docs), 5) })
	t.Run("modules", func(t *testing.T) {
		atLeast(t, "module selectors", checkDocModuleSelectors(t, docSetCommands(docs)), 10)
	})
}

func TestDocCommandsInlineRepoDocs(t *testing.T) {
	checkInlineSpans(t, driftDocs(t))
}

// TestDocsSite runs the documentation checks over a docs-site checkout:
//
//	DOCS_SITE_DIR=~/docs go test ./pkg/cli -run TestDocsSite
func TestDocsSite(t *testing.T) {
	root, all := docsSite(t)
	docs := siteProductPages(all)
	prepareCommandTree(rootCmd)
	t.Run("commands", func(t *testing.T) {
		for _, name := range sortedMapKeys(docs) {
			checkDocCommands(t, doclex.Markdown(name, docs[name]))
		}
	})
	t.Run("inline commands", func(t *testing.T) { checkInlineSpans(t, docs) })
	t.Run("flags", func(t *testing.T) { checkDocFlagSpans(t, docs) })
	t.Run("env", func(t *testing.T) { checkDocEnvVars(t, docs) })
	t.Run("make", func(t *testing.T) { checkDocMakeTargets(t, docs) })
	t.Run("go version", func(t *testing.T) { checkDocGoVersion(t, docs) })
	t.Run("modules", func(t *testing.T) { checkDocModuleSelectors(t, docSetCommands(docs)) })
	t.Run("config", func(t *testing.T) { checkDocConfigKeys(t, docs) })
	t.Run("extension API", func(t *testing.T) { checkDocExtensionAPI(t, docs) })
	t.Run("links", func(t *testing.T) { checkSiteLinks(t, root, all) })
	t.Run("navigation", func(t *testing.T) { checkSiteNavigation(t, root, all) })
	t.Run("top-level commands", func(t *testing.T) {
		ref := docs["others/cli-references.mdx"]
		for _, c := range rootCmd.Commands() {
			if c.Hidden || c.Name() == "help" || c.Name() == "completion" {
				continue
			}
			if !regexp.MustCompile(`vigolium ` + regexp.QuoteMeta(c.Name()) + `\b`).MatchString(ref) {
				t.Errorf("others/cli-references.mdx never shows `vigolium %s` (%s)", c.Name(), c.Short)
			}
		}
	})
	t.Run("counts", func(t *testing.T) {
		active, passive := modules.DefaultRegistry.ActiveModuleCount(), modules.DefaultRegistry.PassiveModuleCount()
		want := map[string]int{"active": active, "passive": passive, "": active + passive}
		re := regexp.MustCompile(`(?i)\b(\d{3})\+? (?:(active|passive)\b|(?:\w+ ){0,3}modules\b)`)
		docLines(docs, func(name string, line int, text string) {
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				if n := want[strings.ToLower(m[2])]; m[1] != itoa(int64(n)) {
					t.Errorf("%s:%d: %q, the registry has %d", name, line, m[0], n)
				}
			}
		})
	})
}

// checkInlineSpans validates the `vigolium …` code spans outside fences.
func checkInlineSpans(t *testing.T, docs map[string]string) {
	t.Helper()
	prepareCommandTree(rootCmd)
	for _, name := range sortedMapKeys(docs) {
		for _, c := range inlineSkillSpans(name, docs[name]) {
			if _, err := validateDocArgv(rootCmd, c.Argv, c.DeprecatedOK, 0); err != nil {
				// A span naming a command or a flag is prose, not a full
				// command: a missing value or positional is fine.
				if strings.Contains(err.Error(), "flag needs an argument") || strings.HasPrefix(err.Error(), "positional arguments:") {
					continue
				}
				t.Errorf("%s: `%s`\n  -> %v", c.Where(), c.Text, err)
			}
		}
	}
}

// mintSlug is Mintlify's anchor for a heading: GitHub's, with runs of hyphens
// collapsed and trimmed.
func mintSlug(h string) string {
	return strings.Trim(regexp.MustCompile(`-+`).ReplaceAllString(headingSlug(h), "-"), "-")
}

var mdxTitleAnchor = regexp.MustCompile(`<(?:Accordion|Tab|Step|Update)\b[^>]*?\b(?:title|label)="([^"]+)"`)

func siteAnchors(body string) map[string]bool {
	out := map[string]bool{}
	for a := range docAnchors(body) {
		out[a], out[mintSlug(a)] = true, true
	}
	for _, m := range mdxTitleAnchor.FindAllStringSubmatch(body, -1) {
		out[mintSlug(m[1])] = true
	}
	return out
}

func checkSiteLinks(t *testing.T, root string, pages map[string]string) {
	t.Helper()
	page := func(p string) (string, bool) {
		for _, name := range []string{p + ".mdx", p + ".md", path.Join(p, "index.mdx")} {
			if body, ok := pages[strings.TrimPrefix(name, "/")]; ok {
				return body, true
			}
		}
		return "", false
	}
	for _, name := range sortedMapKeys(pages) {
		_, prose := doclex.Fences(pages[name])
		for line, text := range prose {
			text = mdCodeSpan.ReplaceAllString(text, "``")
			for _, m := range append(mdLink.FindAllStringSubmatch(text, -1), htmlRef.FindAllStringSubmatch(text, -1)...) {
				if externalLink.MatchString(m[1]) {
					continue
				}
				file, anchor, _ := strings.Cut(m[1], "#")
				body := pages[name]
				if file != "" {
					if !strings.HasPrefix(file, "/") {
						file = path.Join(path.Dir(name), file)
					}
					var ok bool
					if body, ok = page(strings.Trim(file, "/")); !ok {
						if _, err := os.Stat(filepath.Join(root, file)); err != nil {
							t.Errorf("%s:%d: link %q points to no page or file", name, line, m[1])
						}
						continue
					}
				}
				if anchor != "" && !siteAnchors(body)[anchor] {
					t.Errorf("%s:%d: link %q names no heading", name, line, m[1])
				}
			}
		}
	}
}

func checkSiteNavigation(t *testing.T, root string, pages map[string]string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "docs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Navigation any `json:"navigation"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	inNav := map[string]bool{"index": true}
	var walk func(v any, inPages bool)
	walk = func(v any, inPages bool) {
		switch v := v.(type) {
		case map[string]any:
			for k, e := range v {
				walk(e, k == "pages" || inPages && k == "root")
			}
		case []any:
			for _, e := range v {
				walk(e, inPages)
			}
		case string:
			if inPages {
				if inNav[v] = true; pages[v+".mdx"] == "" {
					t.Errorf("docs.json navigation names %q, which has no page", v)
				}
			}
		}
	}
	walk(doc.Navigation, false)
	for name := range pages {
		if p, ok := strings.CutSuffix(name, ".mdx"); ok && !inNav[p] {
			t.Errorf("%s is not in docs.json navigation", name)
		}
	}
}
