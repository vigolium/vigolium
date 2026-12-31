package cli

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/terminal"
)

// `vigolium -h` names the tools it can stand in for in one short section
// instead of a row each, and the commands still exist.
func TestRootHelpKeepsStandInsOutOfTheCommandList(t *testing.T) {
	root := preparedMachineTree(t)
	help := terminal.StripANSI(root.UsageString())
	_, rest, ok := strings.Cut(help, "Available Commands:\n")
	require.True(t, ok)
	list, after, ok := strings.Cut(rest, "\n\n")
	require.True(t, ok)
	section, _, _ := strings.Cut(after, "\n\n")
	assert.Contains(t, section, "Can replace:")
	assert.LessOrEqual(t, strings.Count(section, "\n"), 3)
	for _, s := range shimSpecs {
		assert.NotContains(t, list, "\n  "+s.name+" ")
		assert.Contains(t, section, s.name)
		c, _, err := root.Find([]string{s.name})
		require.NoError(t, err)
		assert.False(t, c.Hidden, "%s stays in the schema and the flag reference", s.name)
	}
	assert.Contains(t, list, "\n  scan ")
}

func TestCommandExamples(t *testing.T) {
	c := &cobra.Command{Use: "x", Example: FormatExamples(
		"# One", "vigolium a", "vigolium b", "", "# Two", "# lines", `vigolium c \`, "  --flag")}
	assert.Equal(t, []manExample{
		{Comment: "One", Command: "vigolium a"},
		{Command: "vigolium b"},
		{Comment: "Two lines", Command: "vigolium c \\\n--flag"},
	}, commandExamples(c))
}

// -h stops at briefExampleMax and says where the rest are; man prints them all.
func TestBriefAndFullExamples(t *testing.T) {
	preparedMachineTree(t)
	all := commandExamples(scanCmd)
	require.Greater(t, len(all), briefExampleMax)
	brief := terminal.StripANSI(exampleSection(scanCmd))
	assert.Contains(t, brief, "vigolium man scan")
	assert.NotContains(t, brief, all[len(all)-1].Command)
	swapGlobal(t, &manPage, true)
	assert.Contains(t, terminal.StripANSI(exampleSection(scanCmd)), all[len(all)-1].Command)
}

func TestManResolvesAndCoversSubcommands(t *testing.T) {
	root := preparedMachineTree(t)
	c, err := resolveManTarget(root, []string{"skill", "setup"})
	require.NoError(t, err)
	assert.Same(t, skillsSetupCmd, c, "an alias resolves")

	_, err = resolveManTarget(root, []string{"db", "statz"})
	require.Error(t, err)
	assert.Equal(t, ExitUsageError, classifyExitCode(err))

	page := terminal.StripANSI(manSubcommandPages(dbCmd))
	for _, sub := range manDescendants(dbCmd) {
		assert.Contains(t, page, sub.CommandPath()+"\n")
		for _, ex := range commandExamples(sub) {
			assert.Contains(t, page, strings.Split(ex.Command, "\n")[0])
		}
	}

	doc := emitCaptured(t, func() error { return runMan(manCmd, []string{"db"}) })
	item := requireEnvelope(t, doc, "man", "read")[0].(map[string]any)
	assert.Equal(t, "db", item["command"])
	assert.NotEmpty(t, item["subcommands"])
}
