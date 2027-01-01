package cli

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vigolium/vigolium/pkg/apicontract"
	"github.com/vigolium/vigolium/pkg/cli/internal/clicommon"
	"github.com/vigolium/vigolium/pkg/harvester"
	"github.com/vigolium/vigolium/pkg/osint"
	"github.com/vigolium/vigolium/pkg/terminal"
)

// `vigolium recon` asks third parties what they already know about a target:
// certificate logs, passive DNS, search engines, archives, routing registries.
// It stores nothing and sends nothing to the target.

var reconCmd = &cobra.Command{
	Use:   "recon",
	Short: "Look a target up in public sources, without touching it",
	Long: `recon asks public and keyed third-party sources what they already know about a
target. It sends nothing to the target, and it stores nothing about it: no
database, no project.

  vigolium recon subs <domain...>          subdomains (subfinder's sources, certificate logs)
  vigolium recon search <query...>         exposed hosts from search engines (uncover)
  vigolium recon urls <domain...>          known URLs from archives and indexes
  vigolium recon ports <ip|cidr...>        open ports Shodan's InternetDB has seen
  vigolium recon asn <asn|ip|org...>       address ranges of an AS, an address or an organization
  vigolium recon ptr <ip|cidr...>          hostnames addresses point back to
  vigolium recon cdn <ip|domain...>        which addresses are a CDN, web firewall or cloud
  vigolium recon cluster <ip|domain...>    addresses grouped by the AS that announces them
  vigolium recon related <domain|org...>   other domains that may have the same owner, graded
  vigolium recon tenant <domain...>        Microsoft 365, Okta and Auth0 tenants
  vigolium recon dns <domain...>           mail spoofing protection, mail and SaaS vendors
  vigolium recon apps <domain...>          Android apps a site vouches for
  vigolium recon code <text...>            public code and packages that mention the text
  vigolium recon web <query...>            web pages, from ten search engines
  vigolium recon keys                      which subfinder and uncover keys were found

Input is arguments, -T files, or one per line on stdin. Output is one value per
line (cdn, cluster, dns and tenant: tab-separated), ready to pipe; -j has every
field and which source said it. A source that fails is reported on stderr and in
source_errors.

API keys come from the config files subfinder and uncover already use. Plain
` + "`vigolium recon`" + ` lists every source and whether it has the key it needs.`,
	Example: "  vigolium recon subs example.com\n" +
		"  vigolium recon asn AS13335 -j\n" +
		"  vigolium recon subs example.com | vigolium recon urls -",
}

var (
	reconSources   []string
	reconTimeout   time.Duration
	reconNoBrowser bool
)

func init() {
	// RunE is set here, not in the literal: the help it prints walks the tree.
	reconCmd.RunE = runRecon
	rootCmd.AddCommand(reconCmd)
}

// reconUnpaged is why a recon result has no --offset.
const reconUnpaged = "asks third parties: a second page would ask them again"

// reconRequestTimeout is the --timeout help of commands that send small requests.
const reconRequestTimeout = "Time to wait for one request (default 30s)"

// registerReconFlags adds the flags every recon lookup takes.
func registerReconFlags(cmd *cobra.Command, input, timeoutUsage string) {
	f := cmd.Flags()
	f.StringArrayVarP(&globalTargetFiles, "target-file", "T", nil, "File of "+input+", one per line (repeatable)")
	f.DurationVar(&reconTimeout, "timeout", 0, timeoutUsage)
	registerRowShapingFlags(f)
	registerTSVFlags(f)
}

func registerReconSources(cmd *cobra.Command, known []string) {
	cmd.Flags().StringSliceVar(&reconSources, "sources", nil, "Only these sources (comma-separated): "+strings.Join(known, ", "))
}

// registerReconPageFlags is registerReconFlags for a command that also reads
// sites without an API.
func registerReconPageFlags(cmd *cobra.Command, input string, sources []string) {
	registerReconFlags(cmd, input, "Time to wait for one page (default 40s)")
	registerReconSources(cmd, sources)
	cmd.Flags().BoolVar(&reconNoBrowser, "no-browser", false, "Never open a page in Chrome when the plain request is refused")
}

// reconExtras are the top-level keys of every `recon -j` document.
type reconExtras struct {
	Queries []string `json:"queries"`
	Sources []string `json:"sources"`
	// SkippedNoKey are the selected sources that need an API key and have none.
	SkippedNoKey []string `json:"skipped_no_key"`
	// SourceErrors are the sources that failed; items cover the others.
	SourceErrors []osint.SourceError `json:"source_errors"`

	// asked is how many lookups were made, when the caller knows.
	asked int
}

// reconInput collects arguments, -T files and stdin ("-", or nothing named and
// stdin piped), normalized and deduplicated in order. normalize returns "" to
// drop a value.
func reconInput(args []string, normalize func(string) string) ([]string, error) {
	var raw []string
	stdin := len(args) == 0 && len(globalTargetFiles) == 0 && !stdinIsTerminal()
	for _, a := range args {
		if a == "-" {
			stdin = true
			continue
		}
		raw = append(raw, a)
	}
	lines, err := readTargetFilesLines(globalTargetFiles)
	if err != nil {
		return nil, err
	}
	raw = append(raw, lines...)
	if stdin {
		data, err := readStdin()
		if err != nil {
			return nil, fmt.Errorf("reading stdin: %w", err)
		}
		raw = append(raw, targetLinesFrom(string(data))...)
	}
	var out []string
	seen := map[string]bool{}
	for _, r := range raw {
		if v := normalize(strings.TrimSpace(r)); v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil, usageErrorf("nothing to look up: pass arguments, -T <file>, or stdin")
	}
	return out, nil
}

func reconVerbatim(s string) string { return s }

// reconPages is the fetcher for sites without an API, using the browser the
// spider is configured with, and a plain client for the others.
func reconPages() (*osint.PageFetcher, *http.Client) {
	timeout := cmp.Or(reconTimeout, 40*time.Second)
	browser := ""
	if settings, err := clicommon.LoadSettings(globalConfig); err == nil {
		browser = settings.Spidering.BrowserPath
	}
	return osint.NewPageFetcher(timeout, globalProxy, !reconNoBrowser, browser), harvester.NewHTTPClient(timeout, globalProxy)
}

// reconClient asks services that have an API.
func reconClient() *http.Client {
	return harvester.NewHTTPClient(cmp.Or(reconTimeout, 30*time.Second), globalProxy)
}

// reconOutput renders one lookup's result.
type reconOutput[T any] struct {
	shaping rowShaping
	format  string
	items   []T
	// value is the plain line; nil when the lines were printed as they arrived.
	value func(T) string
	// count is the number of results when items were streamed and not kept.
	count      int
	extras     reconExtras
	more       []envOpt // further top-level keys
	limitsNote []string // limits hit, for stderr
}

// reconResult is the output of a lookup. value is nil when the plain lines were
// printed as they arrived.
func reconResult[T any](shaping rowShaping, format string, queries []string, res *osint.Result[T], value func(T) string) reconOutput[T] {
	return reconOutput[T]{
		shaping: shaping, format: format, items: res.Items, value: value,
		extras: reconExtras{Queries: queries, Sources: res.Sources, SkippedNoKey: res.NoKey, SourceErrors: res.Errors},
	}
}

// reconStreams reports whether output is plain lines, which can be printed as
// they arrive.
func reconStreams(format string) bool { return !globalJSON && format != "tsv" }

// reconPrinter prints each distinct plain line once, and nothing in the other
// formats.
func reconPrinter(format string) func(string) {
	seen := map[string]bool{}
	return func(v string) {
		if v != "" && !seen[v] && reconStreams(format) {
			seen[v] = true
			fmt.Println(v)
		}
	}
}

func (o reconOutput[T]) emit(cmd *cobra.Command) error {
	if o.items == nil {
		o.items = []T{}
	}
	for _, list := range []*[]string{&o.extras.Queries, &o.extras.Sources, &o.extras.SkippedNoKey} {
		if *list == nil {
			*list = []string{}
		}
	}
	if o.extras.SourceErrors == nil {
		o.extras.SourceErrors = []osint.SourceError{}
	}
	n := max(len(o.items), o.count)
	switch {
	case globalJSON:
		items, err := o.shaping.apply(o.items)
		if err != nil {
			return err
		}
		if err := emitRead(cmd, "", items, int64(len(o.items)), 0, len(o.items),
			append([]envOpt{withExtra("queries", o.extras.Queries), withExtra("sources", o.extras.Sources),
				withExtra("skipped_no_key", o.extras.SkippedNoKey), withExtra("source_errors", o.extras.SourceErrors)}, o.more...)...); err != nil {
			return err
		}
	case o.format == "tsv":
		if err := o.shaping.emitTSV(o.items); err != nil {
			return err
		}
	case o.value != nil:
		line := reconPrinter(o.format)
		for _, it := range o.items {
			line(o.value(it))
		}
	}
	if !globalJSON && !globalSilent {
		reconSummary(n, o.extras)
		if len(o.limitsNote) > 0 {
			fmt.Fprintf(os.Stderr, "%s limit reached: %s; the sources hold more than was read\n",
				terminal.WarningSymbol(), strings.Join(o.limitsNote, ", "))
		}
	}
	return reconOutcome(n, o.extras)
}

// reconSummary says on stderr what the list does not: who answered and who
// did not.
func reconSummary(n int, x reconExtras) {
	fmt.Fprintf(os.Stderr, "%s %d result(s) from %d source(s)\n", terminal.InfoSymbol(), n, len(x.Sources))
	if len(x.SkippedNoKey) > 0 {
		fmt.Fprintf(os.Stderr, "%s %d source(s) skipped, no API key: %s\n", terminal.InfoSymbol(), len(x.SkippedNoKey), strings.Join(x.SkippedNoKey, ", "))
	}
	const shown = 10
	for i, e := range x.SourceErrors {
		if i == shown {
			fmt.Fprintf(os.Stderr, "%s %d more failure(s); -j lists them all\n", terminal.WarningSymbol(), len(x.SourceErrors)-shown)
			break
		}
		about := ""
		if e.Query != "" {
			about = " (" + e.Query + ")"
		}
		fmt.Fprintf(os.Stderr, "%s %s%s: %s\n", terminal.WarningSymbol(), e.Source, about, e.Error)
	}
}

// reconOutcome is the exit status. Free sources fail routinely, so a failure
// next to results is a warning only. With no results it decides whether "none"
// can be believed: no if some sources failed (exit 5), and the lookup did not
// happen at all if every one did (exit 1).
func reconOutcome(n int, x reconExtras) error {
	if n > 0 || len(x.SourceErrors) == 0 {
		return nil
	}
	failed := map[string]bool{}
	for _, e := range x.SourceErrors {
		failed[e.Source] = true
	}
	if len(failed) >= len(x.Sources) && len(x.SourceErrors) >= x.asked {
		return clicommon.CLIError{
			Err:  errors.New("no source answered: " + x.SourceErrors[0].Source + ": " + x.SourceErrors[0].Error),
			Code: apicontract.CodeFailed,
			Hint: "source_errors (-j) lists every failure; check the network, --proxy and `vigolium recon keys`",
		}
	}
	return incompleteErrorf(apicontract.CodePartial, "nothing found, but %d lookup(s) failed", len(x.SourceErrors))
}

// harvestErrors converts the harvester's failures.
func harvestErrors(in []harvester.SourceError) []osint.SourceError {
	out := make([]osint.SourceError, len(in))
	for i, e := range in {
		out[i] = osint.SourceError{Source: e.Source, Query: e.Domain, Error: e.Error}
	}
	return out
}

// reconReach: only third parties are asked. hosts says the arguments are hosts,
// rather than search text or registry names.
func reconReach(hosts bool) reachTrait {
	r := reachTrait{Reach: reachNone, Note: "asks third-party sources; nothing is sent to the target"}
	if hosts {
		r.Targets = []targetSpec{{Positional: positionalEach, Kind: targetHost}, {Flag: "target-file", Kind: targetFile}}
	}
	return r
}

// reconTrait is a networked recon command whose rows are item's; drop names the
// fields left out of the default -j listing.
func reconTrait(item any, drop ...string) commandTrait {
	return commandTrait{Kind: kindRead, DB: dbNone, SendsTraffic: true,
		Shape: rowsShape().owned().unpaged(reconUnpaged).vocabFrom(item).drop(drop...)}
}
