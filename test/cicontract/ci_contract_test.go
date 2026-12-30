// Package cicontract checks the repository's CI wiring: which events run which
// jobs, and that a release cannot skip the unit suite. These are plain files,
// so the checks are static and need neither network nor Docker.
package cicontract

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

type workflow struct {
	On   map[string]yaml.Node `yaml:"on"`
	Jobs map[string]struct {
		If       string      `yaml:"if"`
		Needs    any         `yaml:"needs"`
		Steps    []yaml.Node `yaml:"steps"`
		Strategy struct {
			Matrix struct {
				Include []struct {
					App  string `yaml:"app"`
					Run  string `yaml:"run"`
					Skip string `yaml:"skip"`
				} `yaml:"include"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
	} `yaml:"jobs"`
}

// fastGate are the jobs that run on every dispatched run with no condition.
var fastGate = []string{"lint", "unit"}

// prOnly / aggregate jobs have their own event logic.
var ownLogic = []string{"dependency-review", "ci-ok"}

func loadWorkflow(t *testing.T) workflow {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	var wf workflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse ci.yml: %v", err)
	}
	return wf
}

func TestCIWorkflow_Triggers(t *testing.T) {
	wf := loadWorkflow(t)
	if _, ok := wf.On["workflow_dispatch"]; !ok {
		t.Error("ci.yml must trigger on workflow_dispatch")
	}
	// CI is manual by choice: nothing runs on push, pull request or a cron.
	// Re-add one deliberately, not by accident.
	for _, ev := range []string{"push", "pull_request", "schedule"} {
		if _, ok := wf.On[ev]; ok {
			t.Errorf("ci.yml must not trigger on %s; CI runs only via workflow_dispatch", ev)
		}
	}
}

// Every job outside the fast gate must be restricted to dispatched runs.
func TestCIWorkflow_HeavyJobsAreDispatchOnly(t *testing.T) {
	wf := loadWorkflow(t)
	for _, name := range fastGate {
		job, ok := wf.Jobs[name]
		if !ok {
			t.Errorf("fast-gate job %q missing", name)
			continue
		}
		if job.If != "" {
			t.Errorf("fast-gate job %q must run on every event, has if: %s", name, job.If)
		}
	}
	for _, name := range []string{"race", "postgres", "canary", "benchmark-whitebox", "benchmark-blackbox"} {
		if _, ok := wf.Jobs[name]; !ok {
			t.Errorf("heavy job %q missing", name)
		}
	}
	for name, job := range wf.Jobs {
		if slices.Contains(fastGate, name) || slices.Contains(ownLogic, name) {
			continue
		}
		cond := job.If
		if !strings.Contains(cond, "schedule") && !strings.Contains(cond, "workflow_dispatch") {
			t.Errorf("job %q runs on pull_request/push; gate it with `if: github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'` (has %q)", name, cond)
		}
		if strings.Contains(cond, "pull_request") || strings.Contains(cond, "push") {
			t.Errorf("job %q condition mentions pull_request/push: %q", name, cond)
		}
	}
}

// The release target must run the unit suite first: a red tree never ships.
func TestMakefile_ReleaseTargetsRunUnitTests(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	for _, target := range []string{"public-release"} {
		t.Run(target, func(t *testing.T) {
			re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(target) + `:(.*)$`)
			m := re.FindSubmatch(data)
			if m == nil {
				t.Fatalf("Makefile has no %s: target", target)
			}
			if !slices.Contains(strings.Fields(string(m[1])), "test-unit") {
				t.Errorf("%s must depend on test-unit, prerequisites: %s", target, m[1])
			}
		})
	}
}
