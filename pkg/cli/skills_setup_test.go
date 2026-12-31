package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setupTestEnv is an empty home with only Claude Code's directory in it.
func setupTestEnv(t *testing.T) (home string) {
	t.Helper()
	skillTestEnv(t)
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	t.Setenv("PATH", t.TempDir())
	t.Chdir(t.TempDir())
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".claude"), 0o755))
	swapGlobal(t, skillsSetupOpts, skillsSetupOptions{Scope: "global"})
	swapGlobal(t, &globalForce, false)
	return home
}

func setupRun(t *testing.T, name string, args ...string) (map[string]any, []any) {
	t.Helper()
	cmd, run := skillsSetupCmd, runSkillsSetup
	if name == "remove" {
		cmd, run = skillsRemoveCmd, runSkillsRemove
	}
	doc := emitCaptured(t, func() error { return run(cmd, args) })
	return doc, requireEnvelope(t, doc, "skills "+name, "mutation")
}

func TestSkillsSetupIsIdempotentAndRemoveUndoesIt(t *testing.T) {
	home := setupTestEnv(t)
	settings := filepath.Join(home, ".claude", "settings.json")
	const before = `{
    "z": 1.0,
    "hooks": {
        "SessionStart": [
            {
                "matcher": "startup",
                "hooks": [
                    {
                        "type": "command",
                        "command": "a && b <c>"
                    }
                ]
            }
        ]
    },
    "a": true
}
`
	require.NoError(t, os.WriteFile(settings, []byte(before), 0o600))

	doc, items := setupRun(t, "setup")
	assert.Equal(t, true, doc["changed"])
	require.Len(t, items, 1, "only the agent found on the machine")
	first, err := os.ReadFile(settings)
	require.NoError(t, err)
	assert.Contains(t, string(first), hookCommand())
	info, _ := os.Stat(settings)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "the file keeps its mode")

	doc, _ = setupRun(t, "setup")
	assert.Equal(t, false, doc["changed"])
	second, _ := os.ReadFile(settings)
	assert.Equal(t, string(first), string(second))

	views, err := agentStatuses()
	require.NoError(t, err)
	assert.Equal(t, skillStatusCurrent, views[0].Skill)
	assert.Equal(t, skillKindLinked, views[0].SkillKind)
	assert.Equal(t, hookStatusCurrent, views[0].Hook)

	setupRun(t, "remove")
	after, _ := os.ReadFile(settings)
	assert.Equal(t, before, string(after), "every other key, its order and its text survive")
	assert.NoFileExists(t, filepath.Join(home, ".claude", "skills", defaultInstallSkill, "SKILL.md"))
	doc, _ = setupRun(t, "remove")
	assert.Equal(t, false, doc["changed"])
}

func TestSkillsSetupDryRunAndNoHookWriteLess(t *testing.T) {
	home := setupTestEnv(t)
	skillsSetupOpts.DryRun = true
	setupRun(t, "setup", "claude", "codex")
	assert.NoDirExists(t, filepath.Join(home, ".claude", "skills"))
	assert.NoDirExists(t, filepath.Join(home, ".codex"))

	skillsSetupOpts.DryRun, skillsSetupOpts.NoHook = false, true
	setupRun(t, "setup", "claude")
	assert.FileExists(t, filepath.Join(home, ".claude", "skills", defaultInstallSkill, "SKILL.md"))
	assert.NoFileExists(t, filepath.Join(home, ".claude", "settings.json"))
}

func TestSkillsSetupHonorsAgentDirsAndScope(t *testing.T) {
	home := setupTestEnv(t)
	claude, codex := t.TempDir(), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", claude)
	t.Setenv("CODEX_HOME", codex)
	setupRun(t, "setup", "claude", "codex")
	assert.FileExists(t, filepath.Join(claude, "settings.json"))
	assert.FileExists(t, filepath.Join(claude, "skills", defaultInstallSkill, "SKILL.md"))
	assert.FileExists(t, filepath.Join(codex, "hooks.json"))
	assert.FileExists(t, filepath.Join(home, ".agents", "skills", defaultInstallSkill, "SKILL.md"))

	skillsSetupOpts.Scope = "project"
	setupRun(t, "setup", "codex")
	assert.FileExists(t, filepath.Join(".codex", "hooks.json"))
	assert.FileExists(t, filepath.Join(".agents", "skills", defaultInstallSkill, "SKILL.md"))
}

// A settings file that does not parse, or is shaped unlike hooks, is the
// user's to fix: it is reported and not touched.
func TestSkillsSetupRefusesUnreadableSettings(t *testing.T) {
	home := setupTestEnv(t)
	settings := filepath.Join(home, ".claude", "settings.json")
	for _, bad := range []string{`{bad`, `[]`, `{"hooks": []}`, `{"hooks": {"SessionStart": {}}}`, `{} {}`} {
		require.NoError(t, os.WriteFile(settings, []byte(bad), 0o600))
		_, _, err := ensureHook(settings, false)
		assert.Error(t, err, bad)
		got, _ := os.ReadFile(settings)
		assert.Equal(t, bad, string(got))
	}
}

func TestSkillsSetupFollowsASymlinkedSettingsFile(t *testing.T) {
	home := setupTestEnv(t)
	real := filepath.Join(t.TempDir(), "settings.json")
	require.NoError(t, os.WriteFile(real, []byte("{}"), 0o644))
	link := filepath.Join(home, ".claude", "settings.json")
	require.NoError(t, os.Symlink(real, link))
	_, changed, err := ensureHook(link, false)
	require.NoError(t, err)
	assert.True(t, changed)
	info, _ := os.Lstat(link)
	assert.NotZero(t, info.Mode()&os.ModeSymlink, "the link is kept")
	got, _ := os.ReadFile(real)
	assert.Contains(t, string(got), hookEvent)
}

// An older spelling of the hook is replaced, not joined by a second one.
func TestEnsureHookReplacesAnOlderSpelling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hooks.json")
	old := `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"/opt/vigolium skill context"},{"type":"command","command":"mine"}]}]}}`
	require.NoError(t, os.WriteFile(path, []byte(old), 0o644))
	before, changed, err := ensureHook(path, false)
	require.NoError(t, err)
	assert.Equal(t, hookStatusStale, before)
	assert.True(t, changed)
	raw, _ := os.ReadFile(path)
	assert.NotContains(t, string(raw), "/opt/vigolium")
	assert.Contains(t, string(raw), "mine")
	assert.Equal(t, 1, strings.Count(string(raw), "skills context"))
	assert.True(t, json.Valid(raw))
}

// setup turns a full copy into the linked skill, leaves edits and links alone,
// and doctor refreshes a stale linked skill as a linked one.
func TestLinkedSkillInstallStates(t *testing.T) {
	home := setupTestEnv(t)
	b, err := setupSkillBundle()
	require.NoError(t, err)
	dest := filepath.Join(home, ".claude", "skills", b.Name)
	now := time.Now()
	_, err = installSkillBundle(b, dest, false, "v1", "", now)
	require.NoError(t, err)

	_, err = installLinkedSkill(b, dest, false, "v2", "", now)
	require.NoError(t, err)
	assert.True(t, inspectSkillInstall(dest, "").linked())
	assert.NoDirExists(t, filepath.Join(dest, "references"))

	// Stale: another binary's linked skill, unedited.
	m, _ := readSkillManifest(dest)
	old := []byte("old")
	require.NoError(t, os.WriteFile(filepath.Join(dest, "SKILL.md"), old, 0o644))
	m.Files = linkedSkillFiles(old)
	m.BundleSHA256 = bundleDigest(m.Files)
	require.NoError(t, writeSkillManifest(dest, m))
	assert.Equal(t, skillStatusStale, inspectSkillInstall(dest, "").Status)
	res := fixStaleSkills("v3", "")
	require.Len(t, res, 1)
	assert.True(t, res[0].Success)
	assert.True(t, inspectSkillInstall(dest, "").linked())
	assert.Equal(t, skillStatusCurrent, inspectSkillInstall(dest, "").Status)

	require.NoError(t, os.WriteFile(filepath.Join(dest, "SKILL.md"), []byte("edited"), 0o644))
	_, items := setupRun(t, "setup")
	assert.Equal(t, skillStatusModified, items[0].(map[string]any)["skill"].(map[string]any)["reason"])

	mine := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(mine, "SKILL.md"), []byte("mine"), 0o644))
	require.NoError(t, os.RemoveAll(dest))
	require.NoError(t, os.Symlink(mine, dest))
	for _, verb := range []string{"setup", "remove"} {
		_, items = setupRun(t, verb)
		assert.Equal(t, "symlink", items[0].(map[string]any)["skill"].(map[string]any)["reason"])
	}
	got, _ := os.ReadFile(filepath.Join(mine, "SKILL.md"))
	assert.Equal(t, "mine", string(got))
}

func TestSkillsSetupArguments(t *testing.T) {
	setupTestEnv(t)
	for _, run := range []func() error{
		func() error { return runSkillsSetup(skillsSetupCmd, []string{"cluade"}) },
		func() error {
			skillsSetupOpts.Scope = "globl"
			return runSkillsSetup(skillsSetupCmd, []string{"claude"})
		},
	} {
		err := run()
		require.Error(t, err)
		assert.Equal(t, ExitUsageError, classifyExitCode(err))
	}
}

// The hook must not create a database, and must fit an agent's context cap.
func TestSkillsContextWithoutADatabase(t *testing.T) {
	setupTestEnv(t)
	db := filepath.Join(t.TempDir(), "none.sqlite")
	swapGlobal(t, &globalDB, db)
	text := skillsContextText()
	assert.Contains(t, text, "vigolium skills show")
	assert.Contains(t, text, "no database yet")
	assert.NoFileExists(t, db)
}
