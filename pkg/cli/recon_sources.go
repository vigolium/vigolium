package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/harvester"
	"github.com/vigolium/vigolium/pkg/osint"
	"github.com/vigolium/vigolium/pkg/terminal"
)

// reconSourceGroup is the sources one recon command asks.
type reconSourceGroup struct {
	Command string             `json:"command"`
	Sources []osint.SourceInfo `json:"sources"`
}

// reconSourceGroups lists the sources of every recon command, read from the
// tables the lookups themselves use, and whether each has the key it needs.
func reconSourceGroups() ([]reconSourceGroup, error) {
	subfinder, err := osint.LoadToolConfig(osint.ToolSubfinder, "")
	if err != nil {
		return nil, err
	}
	uncover, err := osint.LoadToolConfig(osint.ToolUncover, "")
	if err != nil {
		return nil, err
	}
	engines, err := osint.EngineInfo(uncover)
	if err != nil {
		return nil, err
	}
	settings, err := clicommon.LoadSettings(globalConfig)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}
	keys, err := reconHarvestKeys(settings, true)
	if err != nil {
		return nil, err
	}
	urls := osint.FreeSourceInfo(harvester.SourceNames()...)
	for i, s := range urls {
		switch {
		case keys.HasKey(s.Name):
			urls[i].State = osint.SourceKeyed
		case keys.MissingKey(s.Name):
			urls[i].State = osint.SourceNeedsKey
		}
	}
	related := osint.FreeSourceInfo(osint.RelatedSources...)
	for i, s := range related {
		if s.Name == "whois" && os.Getenv(osint.ViewDNSKeyEnv) != "" {
			related[i].State = osint.SourceKeyed
		}
	}
	return []reconSourceGroup{
		{"recon subs", osint.SubdomainSourceInfo(subfinder)},
		{"recon search", engines},
		{"recon urls", urls},
		{"recon ports", osint.FreeSourceInfo("internetdb")},
		{"recon asn", osint.FreeSourceInfo(osint.NetworkSources...)},
		{"recon ptr", osint.FreeSourceInfo("doh")},
		{"recon cdn", osint.FreeSourceInfo("cdncheck", "doh")},
		{"recon cluster", osint.FreeSourceInfo("doh", "iptoasn")},
		{"recon related", related},
		{"recon tenant", osint.FreeSourceInfo(osint.TenantSources...)},
		{"recon dns", osint.FreeSourceInfo("doh")},
		{"recon apps", osint.FreeSourceInfo("assetlinks")},
		{"recon code", osint.CodeSourceInfo(subfinder)},
	}, nil
}

// reconSourcesOf narrows the listing to command: all of it for the group, one
// entry for a subcommand, none for a command that asks no source.
func reconSourcesOf(command string) ([]reconSourceGroup, error) {
	if command != "recon" && !strings.HasPrefix(command, "recon ") {
		return nil, nil
	}
	groups, err := reconSourceGroups()
	if err != nil || command == "recon" {
		return groups, err
	}
	for _, g := range groups {
		if g.Command == command {
			return []reconSourceGroup{g}, nil
		}
	}
	return nil, nil
}

// reconSourceLines are the rows of one command's sources, in this order.
var reconSourceLines = []struct {
	label string
	has   func(osint.SourceInfo) bool
}{
	{"free", func(s osint.SourceInfo) bool { return !s.Optional && s.State == osint.SourceFree }},
	{"key found", func(s osint.SourceInfo) bool { return !s.Optional && s.State == osint.SourceKeyed }},
	{"needs a key", func(s osint.SourceInfo) bool { return !s.Optional && s.State == osint.SourceNeedsKey }},
	{"--all", func(s osint.SourceInfo) bool { return s.Optional && s.State != osint.SourceNeedsKey }},
	{"--all + key", func(s osint.SourceInfo) bool { return s.Optional && s.State == osint.SourceNeedsKey }},
}

// renderReconSources draws the Sources section of a recon page.
func renderReconSources(groups []reconSourceGroup) string {
	const width, label = 100, 13
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s\n  %s\n", terminal.BoldYellow("Sources:"),
		terminal.Gray("--all: only runs with that flag, or when named with --sources. Keys: vigolium recon keys"))
	for _, g := range groups {
		fmt.Fprintf(&sb, "\n  %s  %s\n", terminal.BoldCyan(g.Command), terminal.Gray(fmt.Sprint(len(g.Sources))))
		for _, l := range reconSourceLines {
			var names []string
			for _, s := range g.Sources {
				if !l.has(s) {
					continue
				}
				if s.About != "" {
					s.Name += " (" + s.About + ")"
				}
				names = append(names, s.Name)
			}
			if len(names) > 0 {
				fmt.Fprintf(&sb, "    %-*s%s\n", label, l.label, wrapList(names, width-4-label, "\n"+strings.Repeat(" ", 4+label)))
			}
		}
	}
	return sb.String()
}

// wrapList joins names with commas, starting a new line, opened by sep, where
// one would grow past width.
func wrapList(names []string, width int, sep string) string {
	var sb strings.Builder
	used := 0
	for i, n := range names {
		if i < len(names)-1 {
			n += ","
		}
		switch {
		case i == 0:
		case used+1+len(n) > width:
			sb.WriteString(sep)
			used = 0
		default:
			sb.WriteByte(' ')
			used++
		}
		sb.WriteString(n)
		used += len(n)
	}
	return sb.String()
}

// runRecon is the bare group: its help, then every source.
func runRecon(cmd *cobra.Command, args []string) error {
	if err := groupHelpRunE(cmd, args); err != nil {
		return err
	}
	return printReconSources("recon")
}

func printReconSources(command string) error {
	groups, err := reconSourcesOf(command)
	if err != nil || len(groups) == 0 {
		return err
	}
	fmt.Println("\n" + strings.TrimRight(renderReconSources(groups), "\n"))
	return nil
}
