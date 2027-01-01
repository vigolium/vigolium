package server

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	docOperation = regexp.MustCompile("\\b(GET|POST|PUT|PATCH|DELETE)[`\\s|]+(/[\\w/{}:.*-]*)")
	docPathParam = regexp.MustCompile(`:[\w-]+|\{\w+\}|\*`)
)

// TestAPIReferenceDocumentsEveryRoute: every registered route is named, as
// "METHOD /path", somewhere under docs/api-references. The Swagger tests keep
// the spec complete; this keeps the prose reference complete too.
func TestAPIReferenceDocumentsEveryRoute(t *testing.T) {
	files, err := filepath.Glob("../../docs/api-references/*.md")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Skip("docs/api-references is not in this checkout")
	}
	documented := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range docOperation.FindAllStringSubmatch(string(data), -1) {
			documented[m[1]+" "+docPathParam.ReplaceAllString(m[2], "{}")] = true
		}
	}
	var missing []string
	for _, op := range sortedKeys(registeredOperations(t)) {
		if !documented[docPathParam.ReplaceAllString(op, "{}")] {
			missing = append(missing, op)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("registered routes missing from docs/api-references/*.md:\n  %s", strings.Join(missing, "\n  "))
	}
}

// docPages returns every page under docs/ and, when DOCS_SITE_DIR names a
// checkout of github.com/vigolium/docs, the docs site's pages. The site's
// changelog (the past) and Gimorra pages (another program) are left out.
func docPages(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, root := range []string{"../../docs", os.Getenv("DOCS_SITE_DIR")} {
		if root == "" {
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			// docs/planning is git-ignored: local notes, not documentation.
			if d.IsDir() && (d.Name() == ".git" || d.Name() == "gimorra" || d.Name() == "planning") {
				return filepath.SkipDir
			}
			if ext := filepath.Ext(p); d.IsDir() || (ext != ".md" && ext != ".mdx") || d.Name() == "changelog.mdx" {
				return nil
			}
			data, err := os.ReadFile(p)
			out[p] = string(data)
			return err
		})
		if errors.Is(err, fs.ErrNotExist) {
			t.Skipf("%s is not in this checkout", root)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// docRouteElided matches what follows a path that stands for several routes
// (`/api/x[/:uuid]`, `/api/x/{a,b}`, `/api/x/...`) or that opens a request line
// of some target (`POST /api/login?x=1 HTTP/1.1`).
var docRouteElided = regexp.MustCompile(`^(?:\[|,|\.\.|[?\w=&%./:-]* HTTP/\d)`)

// TestDocsNameOnlyRealRoutes is the other direction: every "METHOD /api/path"
// the docs name is a route the server registers.
func TestDocsNameOnlyRealRoutes(t *testing.T) {
	routes := map[string]bool{}
	for op := range registeredOperations(t) {
		routes[docPathParam.ReplaceAllString(op, "{}")] = true
	}
	checked := 0
	for page, body := range docPages(t) {
		prev := ""
		for i, line := range strings.Split(body, "\n") {
			skip := strings.Contains(line, "doccheck: skip") || strings.Contains(prev, "doccheck: skip")
			prev = line
			if skip {
				continue
			}
			for _, m := range docOperation.FindAllStringSubmatchIndex(line, -1) {
				method, path := line[m[2]:m[3]], line[m[4]:m[5]]
				// The Burp and Caido extensions serve the bridge, not vigolium.
				if !strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/api/burp-bridge/") ||
					strings.HasSuffix(path, "*") || strings.HasSuffix(path, "/") || strings.Contains(path, "...") ||
					docRouteElided.MatchString(line[m[5]:]) {
					continue
				}
				checked++
				path = strings.TrimRight(path, ".")
				if !routes[method+" "+docPathParam.ReplaceAllString(path, "{}")] {
					t.Errorf("%s:%d: %s %s is not a registered route (fix it, or mark a target's own path `doccheck: skip`)", page, i+1, method, path)
				}
			}
		}
	}
	if checked < 200 {
		t.Fatalf("only %d operations found; the extraction is broken", checked)
	}
}
