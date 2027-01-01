package cli

import (
	"bufio"
	"cmp"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/harvester"
	"github.com/vigolium/vigolium/pkg/osint"
	"github.com/vigolium/vigolium/pkg/terminal"
)

// harvestRun is a configured URL harvest, shared by `recon urls` and
// `kit harvest`.
type harvestRun struct {
	sources []harvester.Source
	names   []string
	noKey   []string // selected, but without the key they need
	options harvester.Options
}

// newHarvestRun resolves sources and keys from external_harvester in the user's
// config, as the scan's harvest phase does. requested overrides the source set.
// wide adds every other source that can run, uses subfinder's keys for the
// sources the config has none for, and asks urlscan without a key.
func newHarvestRun(requested []string, wide bool) (*harvestRun, error) {
	settings, err := clicommon.LoadSettings(globalConfig)
	if err != nil {
		return nil, fmt.Errorf("loading config: %w", err)
	}
	keys := settings.ExternalHarvester.SourceKeys()
	if wide {
		cfg, err := osint.LoadToolConfig(osint.ToolSubfinder, "")
		if err != nil {
			return nil, err
		}
		keys = reconHarvestKeys(settings, cfg)
	}
	names := slices.Clone(requested)
	if len(names) == 0 {
		names = slices.Clone(settings.ExternalHarvester.Sources)
		if len(names) == 0 {
			names = config.DefaultExternalHarvesterConfig().Sources
		}
		if wide {
			names = append(names, harvester.SourceNames()...)
		}
	}
	for i, n := range names {
		names[i] = strings.ToLower(strings.TrimSpace(n))
	}
	slices.Sort(names)
	names = slices.Compact(names)
	r := &harvestRun{sources: harvester.BuildSources(names, keys, globalProxy), options: settings.ExternalHarvester.HarvesterOptions()}
	for _, s := range r.sources {
		r.names = append(r.names, s.Name())
	}
	for _, n := range names {
		if !slices.Contains(r.names, n) {
			r.noKey = append(r.noKey, n)
		}
	}
	if len(r.sources) == 0 {
		return nil, fmt.Errorf("no usable sources from %v (keyed sources need an API key in config)", names)
	}
	return r, nil
}

// reconHarvestKeys returns the config's keys, those of subfinder for the sources
// the config has none for, and lets urlscan run without one.
func reconHarvestKeys(settings *config.Settings, subfinder *osint.ToolConfig) harvester.SourceKeys {
	keys := settings.ExternalHarvester.SourceKeys()
	keys.FillFrom(osint.SubfinderKeys(subfinder))
	keys.AnonymousURLScan = true
	return keys
}

var reconURLsCmd = &cobra.Command{
	Use:   "urls [domain...|-]",
	Short: "Collect known URLs from archives and indexes",
	Long: `Collect the URLs that archives and indexes know for each domain and its
subdomains: Wayback, Common Crawl, AlienVault OTX, Arquivo, GhostArchive and
urlscan, plus VirusTotal and IntelX when a key is found. Keys come from
external_harvester in your config, else from subfinder's config files.

By default near-identical URLs are thinned out (external_harvester.per_shape) and
each domain is capped (max_urls), as in a scan. --full lifts every cap and reads
all Common Crawl indexes; it can take long and return millions of lines.

--from, --to and the status and type filters look at the archived capture, not at
the site today. Only Wayback, Common Crawl, Arquivo and urlscan can apply them, so
the other sources are left out.

--match-url keeps URLs that contain a text. Wayback, Common Crawl and Arquivo
search for it on their side, so it also works on hosting and collaboration sites
too large to list, such as notion.so or trello.com.`,
	Example: "  vigolium recon urls example.com\n" +
		"  vigolium recon urls example.com --full --timeout 1h > urls.txt\n" +
		"  vigolium recon urls example.com --from 2024 --match-status 200,403\n" +
		"  vigolium recon urls notion.so trello.com --match-url example\n" +
		"  vigolium recon urls -T domains.txt --sources wayback,urlscan -j",
	RunE: withInterruptContext(runReconURLs),
}

var reconURLsShaping = rowShaping{path: "recon urls", defaultTSV: []string{"url"}}

var (
	reconURLsFull   bool
	reconURLsFilter harvester.CaptureFilter
)

// reconURL is one collected URL.
type reconURL struct {
	URL string `json:"url"`
}

// reconURLsExtras are `recon urls -j`'s top-level keys.
type reconURLsExtras struct {
	reconExtras
	Stats  kitHarvestStats `json:"stats"`
	Limits []string        `json:"limits"`
	// SkippedNoFilter are the sources left out because they cannot apply --from,
	// --to, or a status or media type filter.
	SkippedNoFilter []string `json:"skipped_no_filter"`
}

func runReconURLs(cmd *cobra.Command, args []string) error {
	format, err := reconURLsShaping.prepare(cmd)
	if err != nil {
		return err
	}
	for _, s := range reconSources {
		if !slices.Contains(harvester.SourceNames(), strings.ToLower(strings.TrimSpace(s))) {
			return usageErrorf("unknown source %q (want one of %s)", s, strings.Join(harvester.SourceNames(), ", "))
		}
	}
	if err := reconURLsFilter.Validate(); err != nil {
		return usageErrorf("%v", err)
	}
	domains, err := reconInput(args, hostOfNameOrURL)
	if err != nil {
		return err
	}
	run, err := newHarvestRun(reconSources, true)
	if err != nil {
		return err
	}
	noFilter := []string{}
	run.options.Filter = reconURLsFilter
	if reconURLsFilter.Active() {
		run.sources = slices.DeleteFunc(run.sources, func(s harvester.Source) bool {
			if harvester.CanFilter(s) {
				return false
			}
			noFilter = append(noFilter, s.Name())
			return true
		})
		if len(run.sources) == 0 {
			return usageErrorf("none of the sources (%s) can filter by date, status or media type", strings.Join(noFilter, ", "))
		}
		run.names = slices.DeleteFunc(run.names, func(n string) bool { return slices.Contains(noFilter, n) })
		if len(noFilter) > 0 && !globalJSON && !globalSilent {
			fmt.Fprintf(os.Stderr, "%s left out, cannot filter: %s\n", terminal.InfoSymbol(), strings.Join(noFilter, ", "))
		}
	}
	run.options.OnlyDomain, run.options.Exhaustive = true, true
	if reconURLsFull {
		run.options.PerShape, run.options.MaxURLs = -1, -1
		run.options.CDXMaxRows, run.options.CCCollections = -1, -1
	}
	h := harvester.New(run.sources, cmp.Or(reconTimeout, 5*time.Minute)).WithOptions(run.options)
	stream := reconStreams(format)
	items := []reconURL{}
	n := 0
	out := bufio.NewWriterSize(os.Stdout, 64<<10)
	urls := h.Harvest(cmdContext(cmd), domains)
	for u := range urls {
		n++
		if !stream {
			items = append(items, reconURL{URL: u})
			continue
		}
		// A full harvest can be millions of lines: print, do not keep, and hold
		// lines back only while the next one is already there.
		_, _ = out.WriteString(u)
		_ = out.WriteByte('\n')
		if len(urls) == 0 {
			_ = out.Flush()
		}
	}
	_ = out.Flush()
	slices.SortFunc(items, func(a, b reconURL) int { return strings.Compare(a.URL, b.URL) })
	st := h.Stats()
	limits := st.Limits
	if limits == nil {
		limits = []string{}
	}
	return reconOutput[reconURL]{
		shaping: reconURLsShaping, format: format, items: items, count: n,
		extras:     reconExtras{Queries: domains, Sources: run.names, SkippedNoKey: run.noKey, SourceErrors: harvestErrors(st.SourceErrors)},
		more:       []envOpt{withExtra("stats", newKitHarvestStats(st)), withExtra("limits", limits), withExtra("skipped_no_filter", noFilter)},
		limitsNote: limits,
	}.emit(cmd)
}

func init() {
	reconCmd.AddCommand(reconURLsCmd)
	registerReconFlags(reconURLsCmd, "domains", "Time to spend on the whole harvest (default 5m)")
	registerReconSources(reconURLsCmd, harvester.SourceNames())
	f := reconURLsCmd.Flags()
	f.BoolVar(&reconURLsFull, "full", false, "Return everything: no shape thinning, no per-domain cap, all Common Crawl indexes")
	f.StringVar(&reconURLsFilter.From, "from", "", "Only captures from this date on (YYYY, YYYYMM or YYYYMMDD)")
	f.StringVar(&reconURLsFilter.To, "to", "", "Only captures up to this date (YYYY, YYYYMM or YYYYMMDD)")
	f.StringSliceVar(&reconURLsFilter.MatchStatus, "match-status", nil, "Only captures with these HTTP status codes (comma-separated)")
	f.StringSliceVar(&reconURLsFilter.DropStatus, "filter-status", nil, "Leave out captures with these HTTP status codes (comma-separated)")
	f.StringSliceVar(&reconURLsFilter.MatchMIME, "match-type", nil, "Only captures of these media types, such as text/html or application/* (comma-separated)")
	f.StringSliceVar(&reconURLsFilter.DropMIME, "filter-type", nil, "Leave out captures of these media types (comma-separated)")
	f.StringSliceVar(&reconURLsFilter.MatchURL, "match-url", nil, "Only URLs that contain one of these texts, in any case (comma-separated)")
}
