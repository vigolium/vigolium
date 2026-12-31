package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/harvester"
	"github.com/vigolium/vigolium/pkg/osint"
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
	keys, err := reconHarvestKeys(settings, wide)
	if err != nil {
		return nil, err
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

// reconHarvestKeys returns the config's keys; wide also takes subfinder's for
// the sources the config has none for, and lets urlscan run without one.
func reconHarvestKeys(settings *config.Settings, wide bool) (harvester.SourceKeys, error) {
	keys := settings.ExternalHarvester.SourceKeys()
	if !wide {
		return keys, nil
	}
	cfg, err := osint.LoadToolConfig(osint.ToolSubfinder, "")
	if err != nil {
		return keys, err
	}
	keys.FillFrom(osint.SubfinderKeys(cfg))
	keys.AnonymousURLScan = true
	return keys, nil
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
all Common Crawl indexes; it can take long and return millions of lines.`,
	Example: "  vigolium recon urls example.com\n" +
		"  vigolium recon urls example.com --full --timeout 1h > urls.txt\n" +
		"  vigolium recon urls -T domains.txt --sources wayback,urlscan -j",
	RunE: withInterruptContext(runReconURLs),
}

var reconURLsShaping = rowShaping{path: "recon urls", defaultTSV: []string{"url"}}

var reconURLsFull bool

// reconURL is one collected URL.
type reconURL struct {
	URL string `json:"url"`
}

// reconURLsExtras are `recon urls -j`'s top-level keys.
type reconURLsExtras struct {
	reconExtras
	Stats  kitHarvestStats `json:"stats"`
	Limits []string        `json:"limits"`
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
	domains, err := reconInput(args, hostOfNameOrURL)
	if err != nil {
		return err
	}
	run, err := newHarvestRun(reconSources, true)
	if err != nil {
		return err
	}
	run.options.OnlyDomain = true
	if reconURLsFull {
		run.options.PerShape, run.options.MaxURLs = -1, -1
		run.options.CDXMaxRows, run.options.CCCollections = -1, -1
	}
	h := harvester.New(run.sources, cmp.Or(reconTimeout, 5*time.Minute)).WithOptions(run.options)
	stream := reconStreams(format)
	items := []reconURL{}
	n := 0
	for u := range h.Harvest(cmdContext(cmd), domains) {
		n++
		if stream {
			// A full harvest can be millions of lines: print, do not keep.
			fmt.Println(u)
			continue
		}
		items = append(items, reconURL{URL: u})
	}
	slices.SortFunc(items, func(a, b reconURL) int { return strings.Compare(a.URL, b.URL) })
	st := h.Stats()
	limits := st.Limits
	if limits == nil {
		limits = []string{}
	}
	return reconOutput[reconURL]{
		shaping: reconURLsShaping, format: format, items: items, count: n,
		extras:     reconExtras{Queries: domains, Sources: run.names, SkippedNoKey: run.noKey, SourceErrors: harvestErrors(st.SourceErrors)},
		more:       []envOpt{withExtra("stats", newKitHarvestStats(st)), withExtra("limits", limits)},
		limitsNote: limits,
	}.emit(cmd)
}

func init() {
	reconCmd.AddCommand(reconURLsCmd)
	registerReconFlags(reconURLsCmd, "domains", "Time to spend on the whole harvest (default 5m)")
	registerReconSources(reconURLsCmd, harvester.SourceNames())
	f := reconURLsCmd.Flags()
	f.BoolVar(&reconURLsFull, "full", false, "Return everything: no shape thinning, no per-domain cap, all Common Crawl indexes")
}
