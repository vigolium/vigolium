package cli

import (
	"fmt"
	"strings"
	"sync"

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

// reconSourceRow is one lookup; sources reads the config files it needs.
type reconSourceRow struct {
	name    string
	sources func() ([]osint.SourceInfo, error)
}

// reconSourceTable is the sources of every recon lookup, from the tables the
// lookups themselves use where there is one.
func reconSourceTable() []reconSourceRow {
	subfinder := sync.OnceValues(func() (*osint.ToolConfig, error) { return osint.LoadToolConfig(osint.ToolSubfinder, "") })
	withSubfinder := func(list func(*osint.ToolConfig) []osint.SourceInfo) func() ([]osint.SourceInfo, error) {
		return func() ([]osint.SourceInfo, error) {
			cfg, err := subfinder()
			if err != nil {
				return nil, err
			}
			return list(cfg), nil
		}
	}
	free := func(names ...string) func() ([]osint.SourceInfo, error) {
		return func() ([]osint.SourceInfo, error) { return osint.FreeSourceInfo(names...), nil }
	}
	return []reconSourceRow{
		{"subs", withSubfinder(osint.SubdomainSourceInfo)},
		{"search", reconEngineInfo},
		{"urls", func() ([]osint.SourceInfo, error) {
			cfg, err := subfinder()
			if err != nil {
				return nil, err
			}
			return reconHarvestInfo(cfg)
		}},
		{"ports", free("internetdb")},
		{"asn", free(osint.NetworkSources...)},
		{"ptr", free("doh")},
		{"cdn", free("cdncheck", "doh")},
		{"cluster", free("doh", "iptoasn")},
		{"related", func() ([]osint.SourceInfo, error) { return osint.RelatedSourceInfo(), nil }},
		{"tenant", free(osint.TenantSources...)},
		{"dns", free("doh")},
		{"apps", free("assetlinks")},
		{"code", withSubfinder(osint.CodeSourceInfo)},
		{"web", free(osint.WebEngines...)},
	}
}

func reconEngineInfo() ([]osint.SourceInfo, error) {
	cfg, err := osint.LoadToolConfig(osint.ToolUncover, "")
	if err != nil {
		return nil, err
	}
	return osint.EngineInfo(cfg)
}

func reconHarvestInfo(subfinder *osint.ToolConfig) ([]osint.SourceInfo, error) {
	settings, err := clicommon.LoadSettings(globalConfig)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}
	keys := reconHarvestKeys(settings, subfinder)
	var out []osint.SourceInfo
	for _, n := range harvester.SourceNames() {
		out = append(out, osint.NewSourceInfo(n, keys.HasKey(n), keys.MissingKey(n)))
	}
	return out, nil
}

// reconSourcesOf lists the sources of command, a path: every lookup's for recon
// itself, one lookup's for a subcommand, and none for any other command.
func reconSourcesOf(command string) ([]reconSourceGroup, error) {
	if command != "recon" && !strings.HasPrefix(command, "recon ") {
		return nil, nil
	}
	var groups []reconSourceGroup
	for _, row := range reconSourceTable() {
		path := "recon " + row.name
		if command != "recon" && command != path {
			continue
		}
		sources, err := row.sources()
		if err != nil {
			return nil, err
		}
		groups = append(groups, reconSourceGroup{Command: path, Sources: sources})
	}
	return groups, nil
}

// reconSourceLabels are the rows of one lookup's sources, in order.
var reconSourceLabels = []string{"free", "key found", "needs a key", "--all", "--all + key"}

func reconSourceLabel(s osint.SourceInfo) string {
	switch {
	case s.Optional && s.State == osint.SourceNeedsKey:
		return "--all + key"
	case s.Optional:
		return "--all"
	case s.State == osint.SourceNeedsKey:
		return "needs a key"
	case s.State == osint.SourceKeyed:
		return "key found"
	}
	return "free"
}

// renderReconSources draws the Sources section of a recon page.
func renderReconSources(groups []reconSourceGroup) string {
	const width, label = 100, 13
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s\n  %s\n", terminal.BoldYellow("Sources:"),
		terminal.Gray("--all: only runs with that flag, or when named with --sources. Keys: vigolium recon keys"))
	for _, g := range groups {
		fmt.Fprintf(&sb, "\n  %s  %s\n", terminal.BoldCyan(g.Command), terminal.Gray(fmt.Sprint(len(g.Sources))))
		rows := map[string][]string{}
		for _, s := range g.Sources {
			name := s.Name
			if s.About != "" {
				name += " (" + s.About + ")"
			}
			rows[reconSourceLabel(s)] = append(rows[reconSourceLabel(s)], name)
		}
		for _, l := range reconSourceLabels {
			if len(rows[l]) > 0 {
				fmt.Fprintf(&sb, "    %-*s%s\n", label, l, wrapList(rows[l], width-4-label, "\n"+strings.Repeat(" ", 4+label)))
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
