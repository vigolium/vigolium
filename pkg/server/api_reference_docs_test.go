package server

import (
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
