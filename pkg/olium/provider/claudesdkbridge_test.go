package provider

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/agent/agenttypes"
	"github.com/vigolium/vigolium/pkg/olium/stream"
)

// writeFakeBridge creates an executable stub standing in for `vigolium-audit`.
// It records its argv to argvFile (one arg per line) and prints stdoutBody
// verbatim, then exits 0. Returns the script path.
func writeFakeBridge(t *testing.T, argvFile, stdoutBody string) string {
	t.Helper()
	return writeFakeBridgeEnv(t, argvFile, "", stdoutBody)
}

// writeFakeBridgeEnv is writeFakeBridge that also records the stub's
// environment to envFile (one KEY=VALUE per line) when envFile is set.
func writeFakeBridgeEnv(t *testing.T, argvFile, envFile, stdoutBody string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake bridge uses a POSIX shell script")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "vigolium-audit")
	recordEnv := ""
	if envFile != "" {
		recordEnv = "env > \"" + envFile + "\"\n"
	}
	// Single-quote the heredoc terminator so the body is emitted literally
	// (no shell expansion of the JSON braces/dollar signs).
	body := "#!/usr/bin/env bash\n" +
		"printf '%s\\n' \"$@\" > \"" + argvFile + "\"\n" +
		recordEnv +
		"cat <<'BRIDGE_EOF'\n" +
		stdoutBody +
		"\nBRIDGE_EOF\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatalf("write fake bridge: %v", err)
	}
	return script
}

// drainBridge runs one Stream call to completion and returns the events.
func drainBridge(t *testing.T, p *ClaudeSDKBridge, req Request) []stream.Event {
	t.Helper()
	ch, err := p.Stream(context.Background(), req)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	var got []stream.Event
	for ev := range ch {
		got = append(got, ev)
	}
	return got
}

func concatText(evs []stream.Event) string {
	var b strings.Builder
	for _, e := range evs {
		if e.Type == stream.EventTextDelta {
			b.WriteString(e.Delta)
		}
	}
	return b.String()
}

func lastDone(t *testing.T, evs []stream.Event) stream.Event {
	t.Helper()
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Type == stream.EventDone {
			return evs[i]
		}
	}
	t.Fatalf("no EventDone in stream: %+v", evs)
	return stream.Event{}
}

// TestClaudeSDKBridge_StreamSuccess covers the happy path: streamed text +
// inline tool rendering, terminal result with usage, and correct argv.
func TestClaudeSDKBridge_StreamSuccess(t *testing.T) {
	argvFile := filepath.Join(t.TempDir(), "argv")
	ndjson := strings.Join([]string{
		`{"kind":"ready","action":"run","platform":"claude","output":"text"}`,
		`{"kind":"event","event":{"kind":"session","sessionId":"s1","model":"claude-opus-4-7"}}`,
		`{"kind":"event","event":{"kind":"thinking","text":"pondering"}}`,
		`{"kind":"event","event":{"kind":"textDelta","text":"Hello "}}`,
		`{"kind":"event","event":{"kind":"toolCall","id":"t1","tool":"Bash","input":{"command":"vigolium finding --id 42"}}}`,
		`{"kind":"event","event":{"kind":"toolResult","id":"t1","output":"finding is real","isError":false}}`,
		`{"kind":"event","event":{"kind":"textDelta","text":"world"}}`,
		`{"kind":"result","result":{"ok":true,"action":"run","sessionId":"s1","model":"claude-opus-4-7","usd":0.12,"tokens":{"input":1000,"output":50},"outputRaw":"Hello world"}}`,
	}, "\n")

	bin := writeFakeBridge(t, argvFile, ndjson)
	p := NewClaudeSDKBridge(bin, "opus", "claude", BridgeAuth{})
	evs := drainBridge(t, p, Request{Messages: []Message{{Role: RoleUser, Text: "check finding 42"}}})

	text := concatText(evs)
	for _, want := range []string{"Hello ", "world", "🔧 Bash", "vigolium finding --id 42", "↳ finding is real"} {
		if !strings.Contains(text, want) {
			t.Errorf("streamed text missing %q\ngot: %q", want, text)
		}
	}

	// thinking must be a thinking delta, not folded into assistant text.
	var sawThinking bool
	for _, e := range evs {
		if e.Type == stream.EventThinkingDelta && e.Delta == "pondering" {
			sawThinking = true
		}
	}
	if !sawThinking {
		t.Error("expected a thinking delta for the thinking event")
	}

	done := lastDone(t, evs)
	if done.StopReason != stream.StopReasonStop {
		t.Errorf("stop reason = %q, want stop", done.StopReason)
	}
	if done.Usage == nil || done.Usage.Input != 1000 || done.Usage.Output != 50 || done.Usage.TotalTokens != 1050 {
		t.Errorf("usage = %+v, want input=1000 output=50 total=1050", done.Usage)
	}
	if done.Usage != nil && done.Usage.Cost != 0.12 {
		t.Errorf("usage cost = %v, want 0.12", done.Usage.Cost)
	}

	// argv construction: --json, --agent claude, --model opus, --prompt <text>.
	raw, err := os.ReadFile(argvFile)
	if err != nil {
		t.Fatalf("read argv: %v", err)
	}
	argv := string(raw)
	for _, want := range []string{"bridge", "run", "--json", "--agent", "claude", "--model", "opus", "--prompt", "check finding 42"} {
		if !strings.Contains(argv, want) {
			t.Errorf("argv missing %q\ngot:\n%s", want, argv)
		}
	}
	// No auth flags when BridgeAuth is empty (subscription path).
	for _, unwanted := range []string{"--api-key", "--oauth-token", "--oauth-cred-file"} {
		if strings.Contains(argv, unwanted) {
			t.Errorf("argv unexpectedly contains %q with empty auth\ngot:\n%s", unwanted, argv)
		}
	}
}

// TestClaudeSDKBridge_BufferedFallback verifies that when the bridge streams no
// textDelta events, the verbatim final message is emitted so the engine never
// sees an empty turn.
func TestClaudeSDKBridge_BufferedFallback(t *testing.T) {
	argvFile := filepath.Join(t.TempDir(), "argv")
	ndjson := strings.Join([]string{
		`{"kind":"ready","action":"run","platform":"claude"}`,
		`{"kind":"result","result":{"ok":true,"outputRaw":"the whole answer","tokens":{"input":5,"output":7}}}`,
	}, "\n")
	bin := writeFakeBridge(t, argvFile, ndjson)
	p := NewClaudeSDKBridge(bin, "", "claude", BridgeAuth{})
	evs := drainBridge(t, p, Request{Messages: []Message{{Role: RoleUser, Text: "hi"}}})

	if text := concatText(evs); !strings.Contains(text, "the whole answer") {
		t.Errorf("expected buffered outputRaw as text, got %q", text)
	}
	if done := lastDone(t, evs); done.StopReason != stream.StopReasonStop {
		t.Errorf("stop reason = %q, want stop", done.StopReason)
	}

	// Empty model → no --model flag.
	raw, _ := os.ReadFile(argvFile)
	if strings.Contains(string(raw), "--model") {
		t.Errorf("argv should omit --model when model is empty\ngot:\n%s", raw)
	}
}

// TestClaudeSDKBridge_ResultError maps ok:false into an error event + a
// terminal Done with StopReasonError.
func TestClaudeSDKBridge_ResultError(t *testing.T) {
	argvFile := filepath.Join(t.TempDir(), "argv")
	ndjson := strings.Join([]string{
		`{"kind":"ready","action":"run","platform":"claude"}`,
		`{"kind":"result","result":{"ok":false,"error":"agent hit max turns","tokens":{"input":10,"output":0}}}`,
	}, "\n")
	bin := writeFakeBridge(t, argvFile, ndjson)
	p := NewClaudeSDKBridge(bin, "sonnet", "claude", BridgeAuth{})
	evs := drainBridge(t, p, Request{Messages: []Message{{Role: RoleUser, Text: "go"}}})

	var sawErr bool
	for _, e := range evs {
		if e.Type == stream.EventError && strings.Contains(e.Err, "max turns") {
			sawErr = true
		}
	}
	if !sawErr {
		t.Errorf("expected an error event carrying the result error, got %+v", evs)
	}
	if done := lastDone(t, evs); done.StopReason != stream.StopReasonError {
		t.Errorf("stop reason = %q, want error", done.StopReason)
	}
}

// TestClaudeSDKBridge_FatalLine handles a top-level bridge fatal (bad flags /
// setup failure) emitted instead of a result.
func TestClaudeSDKBridge_FatalLine(t *testing.T) {
	argvFile := filepath.Join(t.TempDir(), "argv")
	ndjson := `{"kind":"bridge","ok":false,"error":"missing binary"}`
	bin := writeFakeBridge(t, argvFile, ndjson)
	p := NewClaudeSDKBridge(bin, "", "claude", BridgeAuth{})
	evs := drainBridge(t, p, Request{Messages: []Message{{Role: RoleUser, Text: "x"}}})

	var sawErr bool
	for _, e := range evs {
		if e.Type == stream.EventError && strings.Contains(e.Err, "missing binary") {
			sawErr = true
		}
	}
	if !sawErr {
		t.Errorf("expected an error event from the fatal line, got %+v", evs)
	}
	if done := lastDone(t, evs); done.StopReason != stream.StopReasonError {
		t.Errorf("stop reason = %q, want error", done.StopReason)
	}
}

// TestClaudeSDKBridge_AuthForwarding asserts explicit credentials reach the
// bridge through its environment and never through argv, which every local
// user can read: the API key under the agent's variable, the OAuth token
// under CLAUDE_CODE_OAUTH_TOKEN, each replacing an inherited value.
func TestClaudeSDKBridge_AuthForwarding(t *testing.T) {
	// Placeholders over every variable the bridge may set, so the stub's
	// recorded environment never holds a real credential.
	t.Setenv(agenttypes.EnvAnthropicAPIKey, "FAKE-INHERITED-ANTHROPIC")
	t.Setenv(agenttypes.EnvOpenAIAPIKey, "FAKE-INHERITED-OPENAI")
	t.Setenv(agenttypes.EnvClaudeCodeOAuthToken, "FAKE-INHERITED-OAUTH")
	watched := map[string]bool{agenttypes.EnvAnthropicAPIKey: true, agenttypes.EnvOpenAIAPIKey: true, agenttypes.EnvClaudeCodeOAuthToken: true}

	const apiKey, oauthToken = "FAKE-API-KEY-0001", "FAKE-OAUTH-TOKEN-0001"
	cases := []struct {
		name    string
		agent   string
		auth    BridgeAuth
		wantEnv map[string]string // variable → the one value the child must see
	}{
		{"claude api key", "claude", BridgeAuth{APIKey: apiKey}, map[string]string{
			agenttypes.EnvAnthropicAPIKey:      apiKey,
			agenttypes.EnvOpenAIAPIKey:         "FAKE-INHERITED-OPENAI",
			agenttypes.EnvClaudeCodeOAuthToken: "FAKE-INHERITED-OAUTH",
		}},
		{"codex api key", "codex", BridgeAuth{APIKey: apiKey}, map[string]string{
			agenttypes.EnvOpenAIAPIKey:         apiKey,
			agenttypes.EnvAnthropicAPIKey:      "FAKE-INHERITED-ANTHROPIC",
			agenttypes.EnvClaudeCodeOAuthToken: "FAKE-INHERITED-OAUTH",
		}},
		{"claude oauth token", "claude", BridgeAuth{OAuthToken: oauthToken}, map[string]string{
			agenttypes.EnvClaudeCodeOAuthToken: oauthToken,
			agenttypes.EnvAnthropicAPIKey:      "FAKE-INHERITED-ANTHROPIC",
		}},
		{"claude api key and oauth token", "claude", BridgeAuth{APIKey: apiKey, OAuthToken: oauthToken}, map[string]string{
			agenttypes.EnvAnthropicAPIKey:      apiKey,
			agenttypes.EnvClaudeCodeOAuthToken: oauthToken,
		}},
	}
	ndjson := `{"kind":"result","result":{"ok":true,"outputRaw":"ok","tokens":{"input":1,"output":1}}}`
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			argvFile, envFile := filepath.Join(dir, "argv"), filepath.Join(dir, "env")
			bin := writeFakeBridgeEnv(t, argvFile, envFile, ndjson)
			p := NewClaudeSDKBridge(bin, "", tc.agent, tc.auth)
			_ = drainBridge(t, p, Request{Messages: []Message{{Role: RoleUser, Text: "x"}}})

			raw, err := os.ReadFile(argvFile)
			if err != nil {
				t.Fatalf("read argv: %v", err)
			}
			argv := string(raw)
			for _, unwanted := range []string{apiKey, oauthToken, "--api-key", "--oauth-token"} {
				if strings.Contains(argv, unwanted) {
					t.Errorf("argv contains %q; secrets must not reach the command line\ngot:\n%s", unwanted, argv)
				}
			}

			raw, err = os.ReadFile(envFile)
			if err != nil {
				t.Fatalf("read env: %v", err)
			}
			seen := map[string][]string{}
			for _, line := range strings.Split(string(raw), "\n") {
				if k, v, ok := strings.Cut(line, "="); ok && watched[k] {
					seen[k] = append(seen[k], v)
				}
			}
			for k, want := range tc.wantEnv {
				if got := seen[k]; len(got) != 1 || got[0] != want {
					t.Errorf("child %s = %q, want exactly [%q]", k, got, want)
				}
			}
		})
	}

	// The parent's own environment is untouched.
	for k, want := range map[string]string{
		agenttypes.EnvAnthropicAPIKey:      "FAKE-INHERITED-ANTHROPIC",
		agenttypes.EnvOpenAIAPIKey:         "FAKE-INHERITED-OPENAI",
		agenttypes.EnvClaudeCodeOAuthToken: "FAKE-INHERITED-OAUTH",
	} {
		if got := os.Getenv(k); got != want {
			t.Errorf("parent %s changed to %q", k, got)
		}
	}
}

// TestClaudeSDKBridge_CredFileStaysFlag pins that the cred file, a path, is
// still passed as --oauth-cred-file.
func TestClaudeSDKBridge_CredFileStaysFlag(t *testing.T) {
	argvFile := filepath.Join(t.TempDir(), "argv")
	ndjson := `{"kind":"result","result":{"ok":true,"outputRaw":"ok","tokens":{"input":1,"output":1}}}`
	bin := writeFakeBridge(t, argvFile, ndjson)
	p := NewClaudeSDKBridge(bin, "", "claude", BridgeAuth{OAuthCredFile: "/tmp/creds.json"})
	_ = drainBridge(t, p, Request{Messages: []Message{{Role: RoleUser, Text: "x"}}})
	raw, _ := os.ReadFile(argvFile)
	if !strings.Contains(string(raw), "--oauth-cred-file\n/tmp/creds.json\n") {
		t.Errorf("argv missing --oauth-cred-file /tmp/creds.json\ngot:\n%s", raw)
	}
}

// TestClaudeSDKBridge_ChildEnv covers the environment builder directly: nil
// (inherit unchanged) without a secret, the entry set with one, and the base
// slice never modified.
func TestClaudeSDKBridge_ChildEnv(t *testing.T) {
	base := []string{"PATH=/usr/bin", agenttypes.EnvAnthropicAPIKey + "=FAKE-INHERITED-0001"}
	snapshot := append([]string(nil), base...)

	if env := NewClaudeSDKBridge("/x", "", "claude", BridgeAuth{}).childEnv(base); env != nil {
		t.Errorf("childEnv without a secret = %v, want nil", env)
	}
	if env := NewClaudeSDKBridge("/x", "", "claude", BridgeAuth{OAuthCredFile: "/c.json"}).childEnv(base); env != nil {
		t.Errorf("childEnv with only a cred file = %v, want nil", env)
	}

	got := NewClaudeSDKBridge("/x", "", "claude", BridgeAuth{APIKey: "FAKE-API-KEY-0001"}).childEnv(base)
	want := []string{"PATH=/usr/bin", agenttypes.EnvAnthropicAPIKey + "=FAKE-API-KEY-0001"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("childEnv = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(base, snapshot) {
		t.Errorf("childEnv modified base: %v, want %v", base, snapshot)
	}
}

// TestClaudeSDKBridge_NameDefault checks the agent default and Name().
func TestClaudeSDKBridge_NameDefault(t *testing.T) {
	p := NewClaudeSDKBridge("/bin/true", "", "", BridgeAuth{})
	if p.Name() != "claude-sdk-bridge" {
		t.Errorf("Name() = %q", p.Name())
	}
	if p.agent != "claude" {
		t.Errorf("empty agent should default to claude, got %q", p.agent)
	}
}
