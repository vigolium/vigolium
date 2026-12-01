package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRootShortcutPublishesHeldModuleList: `vigolium -M -j` is the `module ls`
// document. Under Execute the shortcut only holds it; the process used to exit
// before anything published it, so stdout stayed empty.
func TestRootShortcutPublishesHeldModuleList(t *testing.T) {
	t.Run("the shortcut alone only holds the document", func(t *testing.T) {
		withDeferredJSON(t)
		swapGlobal(t, moduleOpts, moduleOptions{ModuleType: "all"})
		out := captureStdout(t, func() { require.NoError(t, listModulesShortcut()) })
		require.Empty(t, out, "nothing reaches stdout until the outcome is published")
		require.NotNil(t, heldResult, "the document is held for the exit path")
	})

	t.Run("the exit path publishes it", func(t *testing.T) {
		cmd := withDeferredJSON(t)
		swapGlobal(t, moduleOpts, moduleOptions{ModuleType: "all"})
		out := captureStdout(t, func() {
			require.NoError(t, listModulesShortcut())
			require.Equal(t, ExitSuccess, rootShortcutExitCode(cmd))
		})
		doc := outcomeDoc(t, out)
		require.Equal(t, true, doc["ok"])
		command, ok := doc["command"].(string)
		require.True(t, ok, "command must be a string, got %T", doc["command"])
		require.Contains(t, command, "module")

		// The rows are `modules` under --json-legacy-keys and `items` otherwise.
		key := "items"
		if _, legacy := doc["modules"]; legacy {
			key = "modules"
		}
		rows, ok := doc[key].([]any)
		require.True(t, ok, "%s must be an array, got %T", key, doc[key])
		require.NotEmpty(t, rows, "the module list is not empty")
	})
}

// TestTextShortcutUnderJSON: the human-only root shortcuts are refused under -j
// as a usage error rather than printing a table onto stdout.
func TestTextShortcutUnderJSON(t *testing.T) {
	swapGlobal(t, &globalJSON, false)
	require.NoError(t, textShortcutUnderJSON("--list-input-mode"))

	globalJSON = true
	for _, flag := range []string{"--list-input-mode", "--full-example"} {
		err := textShortcutUnderJSON(flag)
		require.Error(t, err)
		require.Contains(t, err.Error(), flag)
		require.Equal(t, ExitUsageError, classifyExitCode(err))
	}
}

// TestRootPreRunHasNoBareExit: a root shortcut ends through
// exitAfterRootShortcut, never a bare os.Exit(0), which skips the held -j
// document and the scratch teardown. The one remaining literal is the --usage
// path in Execute.
func TestRootPreRunHasNoBareExit(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(cliRepoRoot(t), "pkg", "cli", "root.go"))
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(string(src), "os.Exit(0)"),
		"root.go must hold exactly one os.Exit(0) (the --usage path); a root shortcut ends with exitAfterRootShortcut(cmd)")
}
