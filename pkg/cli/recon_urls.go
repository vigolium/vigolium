package cli

import (
	"cmp"
	"fmt"
	"net/url"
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
	keys := settings.ExternalHarvester.SourceKeys()
	names := slices.Clone(requested)
	if len(names) == 0 {
		names = slices.Clone(settings.ExternalHarvester.Sources)
		if len(names) == 0 {
			names = config.DefaultExternalHarvesterConfig().Sources
		}
		if wide {
			names = append(names, "ghostarchive", "urlscan", "virustotal", "intelx")
		}
	}
	for i, n := range names {
		names[i] = strings.ToLower(strings.TrimSpace(n))
	}
	slices.Sort(names)
	names = slices.Compact(names)
	if wide {
		cfg, err := osint.LoadToolConfig(osint.ToolSubfinder, "")
		if err != nil {
			return nil, err
		}
		found := osint.SubfinderKeys(cfg)
		for name, dst := range map[string]*string{
			"urlscan": &keys.URLScan, "virustotal": &keys.VirusTotal, "alienvault": &keys.AlienVault, "intelx": &keys.IntelX,
		} {
			if *dst == "" && len(found[name]) > 0 {
				*dst = found[name][0]
			}
		}
		keys.AnonymousURLScan = true
	}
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

var reconURLSources = []string{"wayback", "commoncrawl", "alienvault", "arquivo", "ghostarchive", "urlscan", "virustotal", "intelx"}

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
		if !slices.Contains(reconURLSources, strings.ToLower(strings.TrimSpace(s))) {
			return usageErrorf("unknown source %q (want one of %s)", s, strings.Join(reconURLSources, ", "))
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
	if reconURLsFull {
		run.options.PerShape, run.options.MaxURLs = -1, -1
		run.options.CDXMaxRows, run.options.CCCollections = -1, -1
	}
	h := harvester.New(run.sources, cmp.Or(reconTimeout, 5*time.Minute)).WithOptions(run.options)
	stream := !globalJSON && format != "tsv"
	items := []reconURL{}
	n, foreign := 0, 0
	for u := range h.Harvest(cmdContext(cmd), domains) {
		// urlscan and archived redirects also name the page that led to the
		// domain, or that it led to.
		if !reconURLInDomains(u, domains) {
			foreign++
			continue
		}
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
	st.Kept -= foreign
	st.Invalid += foreign
	limits := st.Limits
	if limits == nil {
		limits = []string{}
	}
	return reconOutput[reconURL]{
		shaping: reconURLsShaping, format: format, items: items, count: n, streamed: true,
		extras:     reconExtras{Queries: domains, Sources: run.names, SkippedNoKey: run.noKey, SourceErrors: harvestErrors(st.SourceErrors)},
		more:       []envOpt{withExtra("stats", newKitHarvestStats(st)), withExtra("limits", limits)},
		limitsNote: limits,
	}.emit(cmd)
}

func reconURLInDomains(rawURL string, domains []string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return slices.ContainsFunc(domains, func(d string) bool { return host == d || strings.HasSuffix(host, "."+d) })
}

func init() {
	reconCmd.AddCommand(reconURLsCmd)
	registerReconFlags(reconURLsCmd, "domains")
	f := reconURLsCmd.Flags()
	f.StringSliceVar(&reconSources, "sources", nil, "Only these sources (comma-separated): "+strings.Join(reconURLSources, ", "))
	f.BoolVar(&reconURLsFull, "full", false, "Return everything: no shape thinning, no per-domain cap, all Common Crawl indexes")
	f.DurationVar(&reconTimeout, "timeout", 0, "Time to spend on the whole harvest (default 5m)")
}
