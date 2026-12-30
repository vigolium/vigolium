package cicontract

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The canary suite is split into jobs by test name.
// Every canary test must land in exactly one of them: a test in none is never
// run, and nothing else would say so.
func TestCIWorkflow_CanarySplitCoversEveryTest(t *testing.T) {
	type job struct {
		app       string
		run, skip *regexp.Regexp // skip is nil when the job skips nothing
	}
	var jobs []job
	for _, inc := range loadWorkflow(t).Jobs["canary"].Strategy.Matrix.Include {
		if inc.Run == "" && inc.Skip == "" {
			t.Fatalf("canary job %q has neither run nor skip, so it would repeat the whole suite", inc.App)
		}
		j := job{app: inc.App, run: regexp.MustCompile(inc.Run)}
		if inc.Skip != "" {
			j.skip = regexp.MustCompile(inc.Skip)
		}
		jobs = append(jobs, j)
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
				if j.run.MatchString(name) && (j.skip == nil || !j.skip.MatchString(name)) {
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
