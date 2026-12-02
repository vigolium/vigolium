package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/nucleitemplates"
)

// templatesCalls records what updateNucleiTemplates asked of its two seams.
type templatesCalls struct {
	installs []nucleitemplates.Pin
	git      [][]string
}

// stubTemplatesSeams replaces the shared installer and git with recorders, so
// no row of the decision table downloads or clones anything. The fake
// installer fails with installErr when it is set.
func stubTemplatesSeams(t *testing.T, installErr error) *templatesCalls {
	t.Helper()
	calls := &templatesCalls{}
	prevInstall, prevGit := installNucleiTemplates, gitRun
	installNucleiTemplates = func(_ context.Context, _ string, pin nucleitemplates.Pin) (*nucleitemplates.Marker, error) {
		calls.installs = append(calls.installs, pin)
		if installErr != nil {
			return nil, installErr
		}
		return &nucleitemplates.Marker{Version: "v9.9.9"}, nil
	}
	gitRun = func(_ context.Context, _ string, args ...string) error {
		calls.git = append(calls.git, args)
		return nil
	}
	t.Cleanup(func() { installNucleiTemplates, gitRun = prevInstall, prevGit })
	return calls
}

// TestUpdateNucleiTemplates walks the decision table of the templates step:
// what the directory is (absent, a git checkout, installer-written, unknown, a
// file) against whether a release is pinned.
func TestUpdateNucleiTemplates(t *testing.T) {
	const (
		absent      = "absent"
		gitCheckout = "git checkout"
		installed   = "installer-written" // marker v1.0.0 / abc123
		unknownDir  = "unknown directory"
		regularFile = "regular file"
	)
	errInstall := errors.New("archive sha256 does not match the pin")
	pinV1 := nucleitemplates.Pin{Version: "v1.0.0"}
	pinV2 := nucleitemplates.Pin{Version: "v2.0.0"}

	tests := []struct {
		name       string
		state      string
		pin        nucleitemplates.Pin
		installErr error

		wantInstalls []nucleitemplates.Pin
		wantGit      []string // the git subcommand of each call, in order
		wantMsg      string   // on success, a substring of the message
		wantChanged  bool     // on success, whether the step reports a change
		wantErr      string   // on failure, a substring of the error
	}{
		{
			name: "pinned, absent: installs the pin", state: absent, pin: pinV2,
			wantInstalls: []nucleitemplates.Pin{pinV2}, wantMsg: "v9.9.9 installed", wantChanged: true,
		},
		{
			// Regression: this used to fetch and hard-reset to the upstream
			// default branch, ignoring the pin.
			name: "pinned, git checkout: installs the pin over it", state: gitCheckout, pin: pinV2,
			wantInstalls: []nucleitemplates.Pin{pinV2}, wantMsg: "v9.9.9 installed", wantChanged: true,
		},
		{
			name: "pinned, already at the pinned version: no download", state: installed, pin: pinV1,
			wantMsg: "already at pinned v1.0.0",
		},
		{
			name: "pinned with digest in another case: no download", state: installed,
			pin:     nucleitemplates.Pin{Version: "v1.0.0", SHA256: "ABC123"},
			wantMsg: "already at pinned v1.0.0",
		},
		{
			name: "pinned, same version but another digest: installs the pin", state: installed,
			pin:          nucleitemplates.Pin{Version: "v1.0.0", SHA256: "def456"},
			wantInstalls: []nucleitemplates.Pin{{Version: "v1.0.0", SHA256: "def456"}}, wantMsg: "v9.9.9 installed", wantChanged: true,
		},
		{
			name: "pinned, installed another version: installs the pin", state: installed, pin: pinV2,
			wantInstalls: []nucleitemplates.Pin{pinV2}, wantMsg: "v9.9.9 installed", wantChanged: true,
		},
		{
			// Regression: this used to fail with "is not a git repository".
			name: "unpinned, installer-written: installs the latest release", state: installed,
			wantInstalls: []nucleitemplates.Pin{{}}, wantMsg: "v9.9.9 installed", wantChanged: true,
		},
		{
			name: "unpinned, git checkout: fetch then reset", state: gitCheckout,
			wantGit: []string{"fetch", "reset"}, wantMsg: "updated", wantChanged: true,
		},
		{
			name: "unpinned, absent: clone", state: absent,
			wantGit: []string{"clone"}, wantMsg: "cloned", wantChanged: true,
		},
		{
			name: "unknown directory, unpinned: refused", state: unknownDir,
			wantErr: "neither a git checkout nor a vigolium-installed templates directory",
		},
		{
			name: "unknown directory, pinned: refused", state: unknownDir, pin: pinV2,
			wantErr: "neither a git checkout nor a vigolium-installed templates directory",
		},
		{
			name: "regular file: refused", state: regularFile, pin: pinV2,
			wantErr: "is not a directory",
		},
		{
			name: "installer error is wrapped", state: absent, pin: pinV2, installErr: errInstall,
			wantInstalls: []nucleitemplates.Pin{pinV2}, wantErr: "install nuclei templates",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := stubTemplatesSeams(t, tc.installErr)

			dir := filepath.Join(t.TempDir(), "nuclei-templates")
			switch tc.state {
			case absent:
			case gitCheckout:
				if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
					t.Fatal(err)
				}
			case installed:
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := nucleitemplates.WriteMarker(dir, nucleitemplates.Marker{Version: "v1.0.0", SHA256: "abc123"}); err != nil {
					t.Fatal(err)
				}
			case unknownDir:
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "mine.yaml"), []byte("id: mine\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			case regularFile:
				if err := os.WriteFile(dir, []byte("not a directory"), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			msg, changed, err := updateNucleiTemplates(dir, tc.pin)

			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("no error, message %q; want an error containing %q", msg, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
				}
				if tc.installErr != nil && !errors.Is(err, tc.installErr) {
					t.Errorf("error %q does not wrap the installer's error", err)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if !strings.Contains(msg, tc.wantMsg) {
					t.Errorf("message = %q, want it to contain %q", msg, tc.wantMsg)
				}
				if changed != tc.wantChanged {
					t.Errorf("changed = %v, want %v", changed, tc.wantChanged)
				}
			}

			if !reflect.DeepEqual(calls.installs, tc.wantInstalls) {
				t.Errorf("installer called with %+v, want %+v", calls.installs, tc.wantInstalls)
			}
			var gotGit []string
			for _, args := range calls.git {
				if len(args) == 0 {
					t.Fatalf("git called with no arguments: %v", calls.git)
				}
				gotGit = append(gotGit, args[0])
			}
			if !reflect.DeepEqual(gotGit, tc.wantGit) {
				t.Errorf("git calls = %v (%v), want %v", gotGit, calls.git, tc.wantGit)
			}
		})
	}
}

// A pinned release that is already installed is recorded as current, not ok,
// so `vigolium update -j` reports changed: false when nothing was downloaded.
func TestTemplatesUpdateStepAlreadyPinnedIsUnchanged(t *testing.T) {
	calls := stubTemplatesSeams(t, nil)
	dir := filepath.Join(t.TempDir(), "nuclei-templates")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := nucleitemplates.WriteMarker(dir, nucleitemplates.Marker{Version: "v1.0.0", SHA256: "abc123"}); err != nil {
		t.Fatal(err)
	}

	step, err := runTemplatesUpdateStep(dir, nucleitemplates.Pin{Version: "v1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if step.Status != stepCurrent || !strings.Contains(step.Message, "already at pinned v1.0.0") {
		t.Fatalf("step = %+v, want status %q", step, stepCurrent)
	}
	if len(calls.installs) != 0 {
		t.Fatalf("installer called: %+v", calls.installs)
	}
	out := updateOutput{Steps: []updateStepResult{{Step: "binary", Status: stepSkipped}, step}}
	if out.changed() {
		t.Fatal("changed() = true for an already-installed pinned release")
	}

	// A pin that differs installs, and that is a change.
	step, err = runTemplatesUpdateStep(dir, nucleitemplates.Pin{Version: "v2.0.0"})
	if err != nil || step.Status != stepOK {
		t.Fatalf("step = %+v, err = %v; want status %q", step, err, stepOK)
	}
}
