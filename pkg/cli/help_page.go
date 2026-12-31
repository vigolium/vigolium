package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vigolium/vigolium/pkg/contract"
	"github.com/vigolium/vigolium/pkg/terminal"
	"github.com/vigolium/vigolium/pkg/utils/textutil"
)

// Every command has two help pages, drawn from the same cobra fields:
//
//   - -h, the short page: the commands an operator picks from and at most
//     briefExampleMax example commands.
//   - `vigolium man <command>`, the full page: every example, and every
//     subcommand with its own examples.
//
// What -h leaves out it names in one line, so nothing is hidden without a way
// to reach it.

// briefExampleMax caps the example commands -h prints.
const briefExampleMax = 10

// helpUnlistedAnnotation marks a command that works, completes and has its own
// help, but is left out of its parent's -h command list. It is display only:
// unlike cobra's Hidden, the schema, the flag reference and suggestions still
// carry the command. The value names the note that stands in for it.
const helpUnlistedAnnotation = "vigolium.help_unlisted"

const (
	unlistedStandIn = "stand-in" // accepts another tool's command line
	unlistedOlder   = "older"    // an earlier verb that a newer one covers
)

// manPage is true while `vigolium man` renders, which prints the full page.
var manPage bool

// listedCommands is the command list of c's help page.
func listedCommands(c *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, sub := range c.Commands() {
		if (sub.IsAvailableCommand() || sub.Name() == "help") && sub.Annotations[helpUnlistedAnnotation] == "" {
			out = append(out, sub)
		}
	}
	return out
}

// unlistedCommands names c's visible subcommands left out for reason.
func unlistedCommands(c *cobra.Command, reason string) []string {
	var out []string
	for _, sub := range c.Commands() {
		if sub.IsAvailableCommand() && sub.Annotations[helpUnlistedAnnotation] == reason {
			out = append(out, sub.Name())
		}
	}
	return out
}

// unlistedNote is the brief section that stands in for the commands
// listedCommands leaves out, "" when it leaves out none.
func unlistedNote(c *cobra.Command) string {
	var sb strings.Builder
	if tools := unlistedCommands(c, unlistedStandIn); len(tools) > 0 {
		fmt.Fprintf(&sb, "\n\n%s\n  %s\n  Run one with its usual flags, such as %s.",
			terminal.BoldYellow("Can replace:"), strings.Join(tools, ", "),
			terminal.Cyan("vigolium ffuf -u https://target/FUZZ -w words.txt"))
	}
	if verbs := unlistedCommands(c, unlistedOlder); len(verbs) > 0 {
		fmt.Fprintf(&sb, "\n\n%s %s", terminal.BoldYellow("Also:"), strings.Join(verbs, ", "))
	}
	return sb.String()
}

// manExample is one example of a command: the command lines and the comment
// above them.
type manExample struct {
	Comment string `json:"comment,omitempty"`
	Command string `json:"command"`
}

// commandExamples splits c's Example text into its commands. A line continued
// with a backslash stays one command.
func commandExamples(c *cobra.Command) []manExample {
	out := []manExample{}
	var comment []string
	continued := false
	for _, line := range strings.Split(terminal.StripANSI(c.Example), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case continued:
			out[len(out)-1].Command += "\n" + line
		case line == "":
			comment = nil
			continue
		case strings.HasPrefix(line, "#"):
			comment = append(comment, strings.TrimSpace(strings.TrimPrefix(line, "#")))
			continue
		default:
			out = append(out, manExample{Comment: strings.Join(comment, " "), Command: line})
			comment = nil // it describes the first command below it only
		}
		continued = strings.HasSuffix(line, `\`)
	}
	return out
}

// exampleSection is the Examples block of c's page: all of them under `man`,
// the first briefExampleMax under -h with a line naming where the rest are.
func exampleSection(c *cobra.Command) string {
	all := commandExamples(c)
	if manPage || len(all) <= briefExampleMax {
		return c.Example
	}
	return fmt.Sprintf("%s\n\n  %s %s", renderExamples(all[:briefExampleMax]),
		terminal.Gray(fmt.Sprintf("%d more:", len(all)-briefExampleMax)), terminal.Cyan(manCommandLine(c)))
}

func renderExamples(examples []manExample) string {
	var lines []string
	for _, ex := range examples {
		if ex.Comment != "" {
			lines = append(lines, "# "+ex.Comment)
		}
		lines = append(lines, strings.Split(ex.Command, "\n")...)
	}
	return FormatExamples(lines...)
}

// manCommandLine is the `vigolium man` invocation for c's full page.
func manCommandLine(c *cobra.Command) string {
	return strings.TrimSpace("vigolium man " + commandPathWithoutRoot(c))
}

var manCmd = &cobra.Command{
	Use:   "man [command...]",
	Short: "Show a command's full page: every example, and its subcommands' examples",
	Long: `Print the full page of a command: its flags and description as -h has them,
every example, and each of its subcommands with their examples. -h is the short
page.

With no command, prints the overview page and one example of each command. With
-j, the page is data: the command's examples, flags and subcommands.`,
	Example: FormatExamples(
		"# Everything about scanning, with every example",
		"vigolium man scan",
		"# A group: each subcommand with its examples",
		"vigolium man db",
		"# One subcommand",
		"vigolium man finding verify",
		"# Every command at a glance",
		"vigolium man",
	),
	Args: cobra.ArbitraryArgs,
}

func init() {
	// RunE is set here, not in the literal: it walks rootCmd.
	manCmd.RunE = runMan
	rootCmd.AddCommand(manCmd)
	registerCommandSchema(contract.Command{Name: "man", Item: manView{}, ItemsKind: contract.ItemsObject,
		Description: "One command's page: its description, flags, examples, and every subcommand below it with its examples."})
}

// manView is the page `man -j` reports. Command is "" for the root.
type manView struct {
	Command     string          `json:"command"`
	Use         string          `json:"use"`
	Aliases     []string        `json:"aliases,omitempty"`
	Short       string          `json:"short"`
	Description string          `json:"description,omitempty"`
	Examples    []manExample    `json:"examples"`
	Flags       []flagUsageView `json:"flags"`
	Subcommands []manSubcommand `json:"subcommands"`
	// Sources are the third parties a recon command asks.
	Sources []reconSourceGroup `json:"sources,omitempty"`
}

// manSubcommand is one command below the page's, at any depth.
type manSubcommand struct {
	Command  string       `json:"command"`
	Use      string       `json:"use"`
	Short    string       `json:"short"`
	Examples []manExample `json:"examples"`
}

func runMan(cmd *cobra.Command, args []string) error {
	target, err := resolveManTarget(cmd.Root(), args)
	if err != nil {
		return err
	}
	if globalJSON {
		view := manViewOf(target)
		if view.Sources, err = reconSourcesOf(view.Command); err != nil {
			return err
		}
		return emitObject(cmd, "", view)
	}
	manPage = true
	defer func() { manPage = false }()
	page := target.UsageString()
	body := manSubcommandPages(target)
	if target == target.Root() {
		body = manOverview(target)
	}
	fmt.Println(strings.TrimRight(page, "\n"))
	if err := printReconSources(commandPathWithoutRoot(target)); err != nil {
		return err
	}
	if body != "" {
		fmt.Println("\n" + strings.TrimRight(body, "\n"))
	}
	return nil
}

// resolveManTarget walks words down the tree. A word that names no command is
// a usage error with the nearest one, never the parent's page.
func resolveManTarget(root *cobra.Command, words []string) (*cobra.Command, error) {
	cur := root
	for _, w := range words {
		var next *cobra.Command
		for _, sub := range cur.Commands() {
			if sub.Name() == w || sub.HasAlias(w) {
				next = sub
				break
			}
		}
		if next == nil {
			return nil, unknownSubcommandError(cur, w, nearestSubcommand(cur, w, true))
		}
		cur = next
	}
	return cur, nil
}

// manDescendants lists every visible command below c, in path order (cobra
// keeps siblings sorted by name).
func manDescendants(c *cobra.Command) []*cobra.Command {
	var out []*cobra.Command
	for _, sub := range c.Commands() {
		if !sub.IsAvailableCommand() {
			continue
		}
		out = append(out, sub)
		out = append(out, manDescendants(sub)...)
	}
	return out
}

// manSubcommandPages renders each command below c with its examples.
func manSubcommandPages(c *cobra.Command) string {
	subs := manDescendants(c)
	if len(subs) == 0 {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s\n", terminal.BoldYellow("Subcommands:"))
	for _, sub := range subs {
		fmt.Fprintf(&sb, "\n  %s\n  %s\n", terminal.BoldCyan(sub.CommandPath()), sub.Short)
		if ex := commandExamples(sub); len(ex) > 0 {
			fmt.Fprintf(&sb, "%s\n", renderExamples(ex))
		}
	}
	return sb.String()
}

// manOverview is the root page's body: one example of each top-level command.
func manOverview(root *cobra.Command) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s\n", terminal.BoldYellow("One example of each command:"))
	for _, sub := range root.Commands() {
		if !sub.IsAvailableCommand() {
			continue
		}
		ex := commandExamples(sub)
		if len(ex) == 0 {
			continue
		}
		fmt.Fprintf(&sb, "%s\n", renderExamples([]manExample{{
			Comment: sub.Name() + ": " + textutil.TruncateUTF8Ellipsis(firstClause(sub.Short), usageDescMax, "…"),
			Command: ex[0].Command,
		}}))
	}
	return sb.String()
}

func manViewOf(c *cobra.Command) manView {
	v := manView{Command: commandPathWithoutRoot(c), Use: c.UseLine(), Aliases: c.Aliases, Short: c.Short,
		Description: c.Long, Examples: commandExamples(c), Flags: collectFlagUsage(c), Subcommands: []manSubcommand{}}
	if v.Flags == nil {
		v.Flags = []flagUsageView{}
	}
	for _, sub := range manDescendants(c) {
		v.Subcommands = append(v.Subcommands, manSubcommand{Command: commandPathWithoutRoot(sub), Use: sub.UseLine(),
			Short: sub.Short, Examples: commandExamples(sub)})
	}
	return v
}
