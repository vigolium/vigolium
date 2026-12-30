package cicontract

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The canary suite runs as one job per vulnerable app, picked by test name.
// Every canary test must land in exactly one of them: a test in none is never
// run, and nothing else would say so.
func TestCIWorkflow_CanarySplitCoversEveryTest(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	var wf struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Include []struct {
						App    string `yaml:"app"`
						Select string `yaml:"select"`
					} `yaml:"include"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse ci.yml: %v", err)
	}

	type job struct {
		app  string
		skip bool
		re   *regexp.Regexp
	}
	var jobs []job
	for _, inc := range wf.Jobs["canary"].Strategy.Matrix.Include {
		flag, pattern, ok := strings.Cut(inc.Select, " ")
		if !ok || (flag != "-run" && flag != "-skip") {
			t.Fatalf("canary job %q: select must be \"-run <regexp>\" or \"-skip <regexp>\", has %q", inc.App, inc.Select)
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			t.Fatalf("canary job %q: %v", inc.App, err)
		}
		jobs = append(jobs, job{app: inc.App, skip: flag == "-skip", re: re})
	}
	if len(jobs) == 0 {
		t.Fatal("the canary job has no matrix.include entries")
	}

	files, err := filepath.Glob(filepath.Join(repoRoot(t), "test", "e2e", "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	testFunc := regexp.MustCompile(`(?m)^func (Test\w+)\(t \*testing\.T\)`)
	tests := 0
	for _, file := range files {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range testFunc.FindAllSubmatch(src, -1) {
			name := string(m[1])
			tests++
			var in []string
			for _, j := range jobs {
				if j.re.MatchString(name) != j.skip {
					in = append(in, j.app)
				}
			}
			if len(in) != 1 {
				t.Errorf("%s runs in %d canary jobs %v, want exactly 1", name, len(in), in)
			}
		}
	}
	if tests == 0 {
		t.Fatal("no tests found in test/e2e")
	}
}
