package cli

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shorthandOwners maps every command path in the tree to the name of the flag
// that binds -S on it ("" when none), the observable result of
// addStatelessShorthand.
func shorthandOwners(root *cobra.Command) map[string]string {
	out := map[string]string{}
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		name := ""
		if f := c.Flags().ShorthandLookup("S"); f != nil {
			name = f.Name
		}
		out[c.CommandPath()] = name
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
	return out
}

// mergeAll forces cobra's lazy persistent-flag merge on every command, the
// state a tree is left in after help rendering or an executed test.
func mergeAll(c *cobra.Command) {
	_ = c.InheritedFlags()
	_ = c.LocalFlags()
	for _, sub := range c.Commands() {
		mergeAll(sub)
	}
}

// statelessFixtureTree mirrors the shapes addStatelessShorthand has to handle:
// the root's long-only persistent --stateless, a command with its own
// -S/--stateless, a command holding the retired -S tombstone, and plain
// commands (one nested) that get the injected -S.
func statelessFixtureTree() *cobra.Command {
	noop := func(*cobra.Command, []string) {}
	root := &cobra.Command{Use: "vigolium", Run: noop}
	registerStatelessRootFlag(root)

	own := &cobra.Command{Use: "finding", Run: noop}
	own.Flags().BoolVarP(&globalStateless, "stateless", "S", false, "")

	tomb := &cobra.Command{Use: "server", Run: noop}
	registerScanOnReceiveFlags(tomb.Flags(), "")

	plain := &cobra.Command{Use: "log", Run: noop}
	plainChild := &cobra.Command{Use: "ls", Run: noop}
	plain.AddCommand(plainChild)

	root.AddCommand(own, tomb, plain)
	return root
}

// The injected -S must not depend on whether cobra merged the root's persistent
// --stateless into a command's flagset before the walk. It used to: a merged
// command already "had" a flag named stateless, so it was skipped, and whether
// root carried -S varied with test order.
func TestAddStatelessShorthandIgnoresMergeOrder(t *testing.T) {
	fresh := statelessFixtureTree()
	addStatelessShorthand(fresh)

	merged := statelessFixtureTree()
	mergeAll(merged)
	addStatelessShorthand(merged)

	want := map[string]string{
		"vigolium":         statelessShorthandFlag,
		"vigolium finding": "stateless",
		"vigolium server":  retiredScanOnReceiveFlag,
		"vigolium log":     statelessShorthandFlag,
		"vigolium log ls":  statelessShorthandFlag,
	}
	assert.Equal(t, want, shorthandOwners(fresh))
	assert.Equal(t, want, shorthandOwners(merged))

	// A second walk (prepareCommandTree runs once per test that needs it) is a
	// no-op, and merging afterwards does not panic or change the answer.
	addStatelessShorthand(fresh)
	mergeAll(fresh)
	assert.Equal(t, want, shorthandOwners(fresh))

	// -S before the subcommand resolves the path on root: it is a bool there,
	// so "finding" is not swallowed as its value.
	for _, root := range []*cobra.Command{fresh, merged} {
		cmd, _, err := root.Find([]string{"-S", "finding"})
		require.NoError(t, err)
		assert.Equal(t, "finding", cmd.Name())
	}
}

// The real tree gives the same answer however often prepareCommandTree runs and
// whatever cobra merged in between.
func TestPrepareCommandTreeStatelessDeterministic(t *testing.T) {
	prepareCommandTree(rootCmd)
	before := shorthandOwners(rootCmd)
	mergeAll(rootCmd)
	prepareCommandTree(rootCmd)
	assert.Equal(t, before, shorthandOwners(rootCmd))

	assert.Equal(t, statelessShorthandFlag, before["vigolium"], "root must accept -S so `vigolium -S finding` resolves")
	assert.Equal(t, retiredScanOnReceiveFlag, before["vigolium server"])
	assert.Equal(t, "stateless", before["vigolium finding"])
	for path, name := range before {
		assert.NotEmpty(t, name, "%s: -S must parse on every command", path)
	}
}

// addStatelessShorthand gives cmd and every subcommand a local -S (bound to
// globalStateless, like --stateless) when the letter is free, so it means one
// thing everywhere.
//
// Not the root persistent flag, which is long-only: a shorthand there would
// collide with the commands that still bind -S themselves, and pflag resolves
// that by panicking at startup rather than by shadowing. Registering per command
// is what lets those keep theirs while every other command accepts the letter.
//
// One structural guard, no exemption list: the letter is free unless the
// command, or a persistent flag it inherits, already binds it. That covers the
// commands with their own -S/--stateless and the `server`/`ingest` retired
// --scan-on-receive tombstone, and self-heals when the tombstone is finally
// removed. Inherited flags are read from the ancestors' PersistentFlags rather
// than from the command's merged flagset, so the guard never depends on whether
// cobra has merged them yet. A name-keyed exemption list would rot in both
// directions: rename a command and it silently stops matching; add a third -S
// owner and the two mechanisms disagree about which is authoritative.
//
// On a read command -S is meaningful (read --db with project scoping off);
// elsewhere it is a documented no-op. Both beat "unknown shorthand flag", which
// exits non-zero with no output — a control that looks live and can only ever
// report nothing. Idempotent: a second walk finds the letter taken everywhere.
func addStatelessShorthand(root *cobra.Command) {
	walkTree(root, addStatelessShorthandTo)
}
