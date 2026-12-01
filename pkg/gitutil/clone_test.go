package gitutil

import (
	"context"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLooksLikeGitURL(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"https://github.com/org/repo", true},
		{"http://example.com/repo.git", true},
		{"git@github.com:org/repo.git", true},
		{"/local/path/to/repo", false},
		{"./relative", false},
		{"github.com/org/repo", false}, // no scheme
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := LooksLikeGitURL(tt.in); got != tt.want {
				t.Errorf("LooksLikeGitURL(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestGitURLToDirName(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{"https", "https://github.com/juice-shop/juice-shop", "github.com_juice-shop_juice-shop", false},
		{"https with .git", "https://github.com/org/repo.git", "github.com_org_repo", false},
		{"ssh git@", "git@github.com:org/repo.git", "github.com_org_repo", false},
		{"nested path", "https://gitlab.com/group/subgroup/repo", "gitlab.com_group_subgroup_repo", false},
		{"no path", "https://github.com", "", true},
		{"no path trailing slash", "https://github.com/", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := GitURLToDirName(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("GitURLToDirName(%q) err = %v, wantErr %v", tt.in, err, tt.wantErr)
			}
			if !tt.wantErr && got != tt.want {
				t.Errorf("GitURLToDirName(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// fakeToken is an obviously fake placeholder; no test here may use a
// real-looking credential.
const fakeToken = "FAKE-TOKEN-0001"

// decodeBasicHeader returns the credential carried by a
// "GIT_CONFIG_VALUE_<n>=Authorization: Basic <base64>" entry, failing the test
// when entry does not have that shape for index n.
func decodeBasicHeader(t *testing.T, entry string, n int) string {
	t.Helper()
	prefix := fmt.Sprintf("GIT_CONFIG_VALUE_%d=Authorization: Basic ", n)
	encoded, ok := strings.CutPrefix(entry, prefix)
	if !ok {
		t.Fatalf("entry %q does not start with %q", entry, prefix)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("credential in %q is not base64: %v", entry, err)
	}
	return string(raw)
}

// findEnv returns the first entry of env starting with prefix.
func findEnv(env []string, prefix string) (string, bool) {
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return kv, true
		}
	}
	return "", false
}

func TestCloneAuthEnv(t *testing.T) {
	tests := []struct {
		name    string
		gitURL  string
		token   string
		base    []string
		wantNil bool
		wantErr bool
		// For a non-nil result: the index the entries are written at, the
		// GIT_CONFIG_COUNT entry, and the GIT_CONFIG_KEY_<index> entry.
		wantIndex int
		wantCount string
		wantKey   string
	}{
		{
			name:      "https url with token",
			gitURL:    "https://github.com/org/repo.git",
			token:     fakeToken,
			wantCount: "GIT_CONFIG_COUNT=1",
			wantKey:   "GIT_CONFIG_KEY_0=http.https://github.com/.extraheader",
		},
		{
			name:      "host with a port keeps the port in the scope",
			gitURL:    "https://git.example.test:8443/org/repo.git",
			token:     fakeToken,
			wantCount: "GIT_CONFIG_COUNT=1",
			wantKey:   "GIT_CONFIG_KEY_0=http.https://git.example.test:8443/.extraheader",
		},
		{
			name:      "http scheme",
			gitURL:    "http://git.example.test/org/repo.git",
			token:     fakeToken,
			wantCount: "GIT_CONFIG_COUNT=1",
			wantKey:   "GIT_CONFIG_KEY_0=http.http://git.example.test/.extraheader",
		},
		{
			name:    "empty token",
			gitURL:  "https://github.com/org/repo.git",
			token:   "",
			wantNil: true,
		},
		{
			// ssh:// parses cleanly but is not http(s): the token must not be
			// attached to it.
			name:    "ssh url takes no token",
			gitURL:  "ssh://git@github.com/org/repo.git",
			token:   fakeToken,
			wantNil: true,
		},
		{
			name:      "existing GIT_CONFIG_COUNT is extended, not replaced",
			gitURL:    "https://github.com/org/repo.git",
			token:     fakeToken,
			base:      []string{"PATH=/usr/bin", "GIT_CONFIG_COUNT=2", "GIT_CONFIG_KEY_0=a.b", "GIT_CONFIG_VALUE_0=c"},
			wantIndex: 2,
			wantCount: "GIT_CONFIG_COUNT=3",
			wantKey:   "GIT_CONFIG_KEY_2=http.https://github.com/.extraheader",
		},
		{
			name:      "unparseable GIT_CONFIG_COUNT counts as zero",
			gitURL:    "https://github.com/org/repo.git",
			token:     fakeToken,
			base:      []string{"GIT_CONFIG_COUNT=not-a-number"},
			wantCount: "GIT_CONFIG_COUNT=1",
			wantKey:   "GIT_CONFIG_KEY_0=http.https://github.com/.extraheader",
		},
		{
			name:    "unparseable url is an error",
			gitURL:  "https://[::1/org/repo.git",
			token:   fakeToken,
			wantNil: true,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cloneAuthEnv(tt.gitURL, tt.token, tt.base)
			if (err != nil) != tt.wantErr {
				t.Fatalf("cloneAuthEnv err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantNil {
				if got != nil {
					t.Fatalf("cloneAuthEnv = %q, want nil", got)
				}
				return
			}
			if len(got) != 4 {
				t.Fatalf("cloneAuthEnv returned %d entries, want 4: %q", len(got), got)
			}
			for _, want := range []string{tt.wantCount, tt.wantKey, "GIT_TERMINAL_PROMPT=0"} {
				if !slices.Contains(got, want) {
					t.Errorf("entries %q missing %q", got, want)
				}
			}
			valuePrefix := fmt.Sprintf("GIT_CONFIG_VALUE_%d=", tt.wantIndex)
			value, ok := findEnv(got, valuePrefix)
			if !ok {
				t.Fatalf("entries %q hold no %s entry", got, valuePrefix)
			}
			if cred := decodeBasicHeader(t, value, tt.wantIndex); cred != "x-access-token:"+fakeToken {
				t.Errorf("credential = %q, want %q", cred, "x-access-token:"+fakeToken)
			}
		})
	}
}

// TestCloneCommand_TokenNotInArgv is the regression test for the token leaking
// through the process argument list, which every local user can read, and into
// the remote URL git records in .git/config.
func TestCloneCommand_TokenNotInArgv(t *testing.T) {
	// Pin the index the entries land at, whatever the environment the tests
	// run in already configures.
	t.Setenv("GIT_CONFIG_COUNT", "")

	const gitURL = "https://github.com/org/repo.git"
	dest := filepath.Join(t.TempDir(), "dest")
	cmd, err := cloneCommand(context.Background(), gitURL, dest, CloneOptions{CloneDepth: 1, AuthToken: fakeToken})
	if err != nil {
		t.Fatalf("cloneCommand: %v", err)
	}

	for _, arg := range cmd.Args {
		if strings.Contains(arg, fakeToken) || strings.Contains(arg, "x-access-token") {
			t.Errorf("argument %q carries the credential", arg)
		}
	}
	if !slices.Contains(cmd.Args, gitURL) {
		t.Errorf("args %q do not hold the clone URL exactly as given (%q)", cmd.Args, gitURL)
	}

	value, ok := findEnv(cmd.Env, "GIT_CONFIG_VALUE_0=")
	if !ok {
		t.Fatalf("cmd.Env holds no GIT_CONFIG_VALUE_0 entry")
	}
	if cred := decodeBasicHeader(t, value, 0); cred != "x-access-token:"+fakeToken {
		t.Errorf("credential in cmd.Env = %q, want %q", cred, "x-access-token:"+fakeToken)
	}
	// The auth entries are added to the inherited environment, not put in its
	// place: git still needs PATH, HOME and the rest.
	if len(cmd.Env) <= 4 {
		t.Errorf("cmd.Env has %d entries; the process environment was dropped", len(cmd.Env))
	}
}

// TestCloneCommand_NoTokenLeavesEnvNil pins that an unauthenticated clone is
// built exactly as before: git inherits the process environment untouched.
func TestCloneCommand_NoTokenLeavesEnvNil(t *testing.T) {
	const gitURL = "https://github.com/org/repo.git"
	dest := filepath.Join(t.TempDir(), "dest")

	cmd, err := cloneCommand(context.Background(), gitURL, dest, CloneOptions{CloneDepth: 1})
	if err != nil {
		t.Fatalf("cloneCommand: %v", err)
	}
	if cmd.Env != nil {
		t.Errorf("cmd.Env = %q, want nil without a token", cmd.Env)
	}
	if want := []string{"git", "clone", "--depth=1", gitURL, dest}; !slices.Equal(cmd.Args, want) {
		t.Errorf("args = %q, want %q", cmd.Args, want)
	}

	cmd, err = cloneCommand(context.Background(), gitURL, dest, CloneOptions{CloneDepth: 1, Branch: "dev"})
	if err != nil {
		t.Fatalf("cloneCommand with a branch: %v", err)
	}
	if want := []string{"git", "clone", "--depth=1", "--branch", "dev", gitURL, dest}; !slices.Equal(cmd.Args, want) {
		t.Errorf("args with a branch = %q, want %q", cmd.Args, want)
	}
}
