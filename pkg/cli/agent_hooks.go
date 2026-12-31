package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/vigolium/vigolium/internal/atomicfile"
)

// The session-start hook `skills setup` adds to a coding agent. Claude Code
// (settings.json) and Codex (hooks.json) read the same shape:
//
//	{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "…"}]}]}}
//
// and both add the command's stdout to the session's context. These files
// belong to the user, so an edit keeps every other key, its order and its
// value text; a file that does not parse is refused, never rewritten.

const hookEvent = "SessionStart"

// hookTimeoutSeconds bounds the hook: a session must not wait on a slow store.
const hookTimeoutSeconds = 10

// Hook states reported by `skills status`.
const (
	hookStatusCurrent = "current" // the command this binary would write
	hookStatusStale   = "stale"   // an older spelling of it, or more than one
	hookStatusMissing = "missing"
)

// hookCommand is the command the hook runs. Where there is a POSIX shell it
// stays silent when vigolium is not on PATH (another machine sharing the
// settings file) and never fails the session.
func hookCommand() string {
	if runtime.GOOS == "windows" {
		return "vigolium skills context"
	}
	return "command -v vigolium >/dev/null 2>&1 && vigolium skills context || true"
}

// hookCommandMark recognises any spelling of our hook command.
var hookCommandMark = regexp.MustCompile(`\bvigolium(\.exe)?["']?\s+skills?\s+context\b`)

// jsonMember is one key of a JSON object, its value kept as written.
type jsonMember struct {
	key   string
	value json.RawMessage
}

// jsonObject is a JSON object that keeps its key order.
type jsonObject []jsonMember

func parseJSONObject(raw []byte) (jsonObject, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok != json.Delim('{') {
		return nil, errors.New("want a JSON object")
	}
	var out jsonObject
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return nil, err
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, jsonMember{k.(string), v})
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("unexpected data after the JSON object")
	}
	return out, nil
}

func (o jsonObject) get(key string) (json.RawMessage, bool) {
	for i := len(o) - 1; i >= 0; i-- { // a repeated key: the last one wins, as JSON readers have it
		if o[i].key == key {
			return o[i].value, true
		}
	}
	return nil, false
}

// set replaces key in place, or appends it.
func (o jsonObject) set(key string, value json.RawMessage) jsonObject {
	for i := len(o) - 1; i >= 0; i-- {
		if o[i].key == key {
			o[i].value = value
			return o
		}
	}
	return append(o, jsonMember{key, value})
}

func (o jsonObject) without(key string) jsonObject {
	var out jsonObject
	for _, m := range o {
		if m.key != key {
			out = append(out, m)
		}
	}
	return out
}

func (o jsonObject) raw() json.RawMessage {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(rawJSON(m.key))
		b.WriteByte(':')
		b.Write(m.value)
	}
	b.WriteByte('}')
	return b.Bytes()
}

// rawJSON encodes v without escaping &, < and >, which a hook command holds.
func rawJSON(v any) json.RawMessage {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimSpace(b.Bytes())
}

// hookHandler is the entry setup writes.
type hookHandler struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout"`
}

// hookFile is one agent settings file, parsed far enough to edit its hook.
type hookFile struct {
	path   string // the file itself, symlinks resolved
	raw    []byte
	top    jsonObject
	hooks  jsonObject
	groups []json.RawMessage // hooks.SessionStart
}

// loadHookFile reads path; a missing or empty file is an empty object.
func loadHookFile(path string) (*hookFile, error) {
	f := &hookFile{path: path}
	// Settings are often a link into a dotfiles repository: edit the target
	// rather than replacing the link.
	if real, err := filepath.EvalSymlinks(path); err == nil {
		f.path = real
	} else if _, lerr := os.Lstat(path); lerr == nil {
		return nil, fmt.Errorf("%s is a link that does not resolve: %w", path, err)
	}
	raw, err := os.ReadFile(f.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	f.raw = raw
	if len(bytes.TrimSpace(raw)) == 0 {
		return f, nil
	}
	refuse := func(what string, err error) (*hookFile, error) {
		return nil, fmt.Errorf("%s: %s, so it was left unchanged: %w", path, what, err)
	}
	if f.top, err = parseJSONObject(raw); err != nil {
		return refuse("not a JSON object", err)
	}
	if v, ok := f.top.get("hooks"); ok {
		if f.hooks, err = parseJSONObject(v); err != nil {
			return refuse(`"hooks" is not an object`, err)
		}
	}
	if v, ok := f.hooks.get(hookEvent); ok {
		if err := json.Unmarshal(v, &f.groups); err != nil {
			return refuse(fmt.Sprintf("hooks.%s is not an array", hookEvent), err)
		}
	}
	return f, nil
}

// hookCommands returns the commands of the group's handlers.
func hookCommands(group json.RawMessage) (g jsonObject, handlers []json.RawMessage, commands []string) {
	g, err := parseJSONObject(group)
	if err != nil {
		return nil, nil, nil
	}
	v, _ := g.get("hooks")
	if json.Unmarshal(v, &handlers) != nil {
		return g, nil, nil
	}
	for _, h := range handlers {
		var c struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(h, &c)
		commands = append(commands, c.Command)
	}
	return g, handlers, commands
}

// status reports whether our hook is in the file.
func (f *hookFile) status() string {
	ours, current := 0, 0
	for _, group := range f.groups {
		_, _, commands := hookCommands(group)
		for _, c := range commands {
			if hookCommandMark.MatchString(c) {
				ours++
				if c == hookCommand() {
					current++
				}
			}
		}
	}
	switch {
	case ours == 0:
		return hookStatusMissing
	case ours == 1 && current == 1:
		return hookStatusCurrent
	}
	return hookStatusStale
}

// drop removes our handlers, and the groups they leave empty.
func (f *hookFile) drop() {
	var groups []json.RawMessage
	for _, group := range f.groups {
		g, handlers, commands := hookCommands(group)
		var kept []json.RawMessage
		for i, h := range handlers {
			if !hookCommandMark.MatchString(commands[i]) {
				kept = append(kept, h)
			}
		}
		switch {
		case len(kept) == len(handlers):
			groups = append(groups, group)
		case len(kept) > 0:
			groups = append(groups, g.set("hooks", rawJSON(kept)).raw())
		}
	}
	f.groups = groups
}

// add appends our hook as a group of its own.
func (f *hookFile) add() {
	f.groups = append(f.groups, rawJSON(map[string]any{
		"hooks": []hookHandler{{Type: "command", Command: hookCommand(), Timeout: hookTimeoutSeconds}},
	}))
}

// save writes the edited file, in the file's own indentation. Containers our
// hook was the only entry of are dropped.
func (f *hookFile) save() error {
	if len(f.groups) > 0 {
		f.hooks = f.hooks.set(hookEvent, joinJSONArray(f.groups))
	} else {
		f.hooks = f.hooks.without(hookEvent)
	}
	if len(f.hooks) > 0 {
		f.top = f.top.set("hooks", f.hooks.raw())
	} else {
		f.top = f.top.without("hooks")
	}
	var out bytes.Buffer
	if err := json.Indent(&out, f.top.raw(), "", jsonIndentOf(f.raw)); err != nil {
		return err
	}
	out.WriteByte('\n')

	perm := os.FileMode(0o644)
	if info, err := os.Stat(f.path); err == nil {
		perm = info.Mode().Perm()
	} else if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
		return err
	}
	return atomicfile.WriteFile(f.path, perm, func(w *bufio.Writer) error {
		_, err := w.Write(out.Bytes())
		return err
	})
}

func joinJSONArray(items []json.RawMessage) json.RawMessage {
	var b bytes.Buffer
	b.WriteByte('[')
	for i, it := range items {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(it)
	}
	b.WriteByte(']')
	return b.Bytes()
}

var jsonFirstIndent = regexp.MustCompile(`^\s*\{\r?\n([ \t]+)"`)

// jsonIndentOf is the indentation raw uses, two spaces when it has none.
func jsonIndentOf(raw []byte) string {
	if m := jsonFirstIndent.FindSubmatch(raw); m != nil {
		return string(m[1])
	}
	return "  "
}

// ensureHook makes path hold exactly our current hook. It returns the state
// found and whether the file changed (or, on a dry run, would).
func ensureHook(path string, dryRun bool) (before string, changed bool, err error) {
	f, err := loadHookFile(path)
	if err != nil {
		return "", false, err
	}
	before = f.status()
	if before == hookStatusCurrent || dryRun {
		return before, before != hookStatusCurrent, nil
	}
	f.drop()
	f.add()
	return before, true, f.save()
}

// removeHook takes every spelling of our hook out of path.
func removeHook(path string, dryRun bool) (before string, changed bool, err error) {
	f, err := loadHookFile(path)
	if err != nil {
		return "", false, err
	}
	before = f.status()
	if before == hookStatusMissing || dryRun {
		return before, before != hookStatusMissing, nil
	}
	f.drop()
	return before, true, f.save()
}

// claudeConfigDir is Claude Code's user directory: $CLAUDE_CONFIG_DIR, else
// ~/.claude.
func claudeConfigDir() (string, error) {
	return agentConfigDir("CLAUDE_CONFIG_DIR", ".claude")
}

// codexConfigDir is Codex's user directory: $CODEX_HOME, else ~/.codex.
func codexConfigDir() (string, error) {
	return agentConfigDir("CODEX_HOME", ".codex")
}

func agentConfigDir(env, sub string) (string, error) {
	if dir := strings.TrimSpace(os.Getenv(env)); dir != "" {
		return filepath.Abs(dir)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, sub), nil
}
