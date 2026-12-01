package cicontract

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// compositeAction is the slice of action.yml these checks read.
type compositeAction struct {
	Runs struct {
		Steps []struct {
			Name string `yaml:"name"`
			Run  string `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"runs"`
}

func loadAction(t *testing.T) compositeAction {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "action.yml"))
	if err != nil {
		t.Fatalf("read action.yml: %v", err)
	}
	var action compositeAction
	if err := yaml.Unmarshal(data, &action); err != nil {
		t.Fatalf("parse action.yml: %v", err)
	}
	return action
}

// GitHub pastes a `${{ ... }}` expression inside `run:` into the script text
// before the shell parses it, so an input value written that way becomes shell
// code on the caller's runner. Expressions in `env:`, `with:` and `if:` are
// evaluated by the runner and passed as data, so those are safe: a script reads
// an input as a quoted environment variable.
func TestAction_RunScriptsHaveNoExpressions(t *testing.T) {
	scripts := 0
	for _, step := range loadAction(t).Runs.Steps {
		if step.Run == "" {
			continue
		}
		scripts++
		if strings.Contains(step.Run, "${{") {
			t.Errorf("step %q has a ${{ ... }} expression inside run:; pass the value through env: instead", step.Name)
		}
	}
	if scripts == 0 {
		t.Fatal("action.yml has no step with a run: script; this check covers nothing")
	}
}

// `bash -n` parses a script without running it, so a YAML edit that breaks the
// shell syntax of a step is caught here and not on a caller's runner.
func TestAction_RunScriptsParse(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not found")
	}
	dir := t.TempDir()
	for i, step := range loadAction(t).Runs.Steps {
		if step.Run == "" {
			continue
		}
		file := filepath.Join(dir, fmt.Sprintf("step-%d.sh", i))
		if err := os.WriteFile(file, []byte(step.Run), 0o600); err != nil {
			t.Fatalf("write the script of step %q: %v", step.Name, err)
		}
		out, err := exec.CommandContext(t.Context(), bash, "-n", file).CombinedOutput()
		if err != nil {
			t.Errorf("step %q does not parse: bash -n: %v\n%s", step.Name, err, out)
		}
	}
}
