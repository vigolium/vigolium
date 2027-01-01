package cli

import (
	"cmp"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vigolium/vigolium/pkg/harvester"
	"github.com/vigolium/vigolium/pkg/osint"
	"github.com/vigolium/vigolium/pkg/terminal"
)

var (
	reconProviderConfig string
	reconExclude        []string
	reconAll            bool
	reconMaxTime        time.Duration
	reconEngines        []string
	reconLimit          int
	reconPagesMax       int
	reconHosts          bool
)

const providerConfigUsage = "provider-config.yaml to read keys from, instead of the ones found by default (see 'recon keys')"

// --- subs ---

var reconSubsCmd = &cobra.Command{
	Use:   "subs [domain...|-]",
	Short: "Find subdomains in passive sources and certificate logs",
	Long: `Collect the known subdomains of each domain from subfinder's passive sources plus
crt.sh and Cert Spotter, which need no key. Nothing is resolved or contacted.

Keys and defaults come from subfinder's own config files; ` + "`vigolium recon keys`" + `
shows which were found. Without --sources, the sources subfinder runs by default
are used.`,
	Example: "  vigolium recon subs example.com\n" +
		"  vigolium recon subs -T domains.txt --all -j\n" +
		"  vigolium recon subs example.com --sources crtsh,certspotter",
	RunE: withInterruptContext(runReconSubs),
}

var reconSubsShaping = rowShaping{path: "recon subs", defaultTSV: []string{"host", "domain", "sources"}}

func runReconSubs(cmd *cobra.Command, args []string) error {
	format, err := reconSubsShaping.prepare(cmd)
	if err != nil {
		return err
	}
	if bad := osint.UnknownSubdomainSource(append(slices.Clone(reconSources), reconExclude...)); bad != "" {
		return usageErrorf("unknown source %q (want one of %s)", bad, strings.Join(osint.SubdomainSources(), ", "))
	}
	domains, err := reconInput(args, hostOfNameOrURL)
	if err != nil {
		return err
	}
	cfg, err := osint.LoadToolConfig(osint.ToolSubfinder, reconProviderConfig)
	if err != nil {
		return err
	}
	res, err := osint.Subdomains(cmdContext(cmd), cfg, domains, osint.SubdomainOptions{
		Sources: reconSources, Exclude: reconExclude, All: reconAll,
		Timeout: reconTimeout, MaxTime: reconMaxTime, Proxy: globalProxy,
	}, func(h osint.Host) { // once per host
		if reconStreams(format) {
			fmt.Println(h.Host)
		}
	})
	if err != nil {
		return err
	}
	return reconResult(reconSubsShaping, format, domains, res, nil).emit(cmd)
}

// --- search ---

var reconSearchCmd = &cobra.Command{
	Use:   "search [query...|-]",
	Short: "Search Shodan, Censys, FOFA and other engines for exposed hosts",
	Long: `Run each query on internet search engines through uncover. A query is passed as
written, in the engine's own syntax, so quote it.

Keys and defaults come from uncover's own config files and environment variables;
` + "`vigolium recon keys`" + ` shows which were found. Without --engine, the engine set
in uncover's config.yaml is used, else shodan. Queries spend the engine's credits.`,
	Example: "  vigolium recon search 'ssl:\"Example Inc\"'\n" +
		"  vigolium recon search -e fofa,censys 'example.com' --limit 500 -j\n" +
		"  vigolium recon search -e all example.com",
	RunE: withInterruptContext(runReconSearch),
}

var reconSearchShaping = rowShaping{path: "recon search", defaultTSV: []string{"ip", "port", "host", "url", "source"}}

func runReconSearch(cmd *cobra.Command, args []string) error {
	format, err := reconSearchShaping.prepare(cmd)
	if err != nil {
		return err
	}
	queries, err := reconInput(args, reconVerbatim)
	if err != nil {
		return err
	}
	cfg, err := osint.LoadToolConfig(osint.ToolUncover, reconProviderConfig)
	if err != nil {
		return err
	}
	engines, err := osint.ResolveEngines(cfg, reconEngines)
	if err != nil {
		return usageErrorf("%v; see `vigolium recon keys`", err)
	}
	line := reconPrinter(format)
	res, err := osint.Search(cmdContext(cmd), cfg, engines, queries, osint.SearchOptions{
		Limit: reconLimit, Timeout: reconTimeout, Proxy: globalProxy,
	}, func(e osint.Exposure) { line(e.Value()) })
	if err != nil {
		return err
	}
	return reconResult(reconSearchShaping, format, queries, res, nil).emit(cmd)
}

// --- ports ---

var reconPortsCmd = &cobra.Command{
	Use:   "ports [ip|cidr...|-]",
	Short: "List open ports Shodan's InternetDB has seen on addresses",
	Long: `Look each address, or every address of a CIDR range, up in Shodan's InternetDB:
open ports, hostnames, software (CPE) and CVE ids. Nothing is sent to the
addresses, and no key is needed. The data is refreshed weekly, and the CVEs are
inferred from versions, not verified.

InternetDB is free for non-commercial use only; commercial use needs a Shodan
licence. It is rate limited, so a large range takes a while.`,
	Example: "  vigolium recon ports 192.0.2.10 198.51.100.0/24\n" +
		"  vigolium recon ports -T ips.txt -j\n" +
		"  vigolium recon ports 192.0.2.10 --hostnames",
	RunE: withInterruptContext(runReconPorts),
}

var reconPortsShaping = rowShaping{path: "recon ports", defaultTSV: []string{"ip", "ports", "hostnames", "vulns"}}

func runReconPorts(cmd *cobra.Command, args []string) error {
	format, err := reconPortsShaping.prepare(cmd)
	if err != nil {
		return err
	}
	queries, err := reconInput(args, reconVerbatim)
	if err != nil {
		return err
	}
	addrs, err := osint.PortTargets(queries)
	if err != nil {
		return usageErrorf("%v", err)
	}
	line := reconPrinter(format)
	res := osint.NewInternetDB(reconClient()).Lookup(cmdContext(cmd), addrs, func(h osint.HostPorts) {
		if reconHosts {
			for _, n := range h.Hostnames {
				line(n)
			}
			return
		}
		for _, p := range h.Ports {
			// AddrPort brackets IPv6, so the line is always host:port.
			if a, err := netip.ParseAddr(h.IP); err == nil && p > 0 && p < 65536 {
				line(netip.AddrPortFrom(a, uint16(p)).String())
			}
		}
	})
	out := reconResult(reconPortsShaping, format, queries, res, nil)
	out.extras.asked = len(addrs)
	return out.emit(cmd)
}

// --- asn ---

var reconASNCmd = &cobra.Command{
	Use:   "asn [asn|ip|cidr|org...|-]",
	Short: "Find the address ranges of an AS number, address or organization",
	Long: `Answer depends on the input:

  AS13335            every prefix the AS announces (RIPEstat, bgp.he.net, asnlookup.com)
  1.1.1.1, 1.1.1.0/24  the announced prefix it is in, with its AS and owner (RIPEstat, ipinfo.io)
  "Example Inc"      AS numbers and prefixes registered under that name (iptoasn.com's
                     table, bgp.he.net search)

A name search matches loosely; check the org column before scanning a range. The
iptoasn.com table (11 MB) is downloaded once a week and kept in ~/.cache/vigolium.`,
	Example: "  vigolium recon asn AS13335\n" +
		"  vigolium recon asn 1.1.1.1 -j\n" +
		"  vigolium recon asn 'Example Inc' --format tsv",
	RunE: withInterruptContext(runReconASN),
}

var reconASNShaping = rowShaping{path: "recon asn", defaultTSV: []string{"cidr", "asn", "org", "country", "sources"}}

func runReconASN(cmd *cobra.Command, args []string) error {
	format, err := reconASNShaping.prepare(cmd)
	if err != nil {
		return err
	}
	queries, err := reconInput(args, reconVerbatim)
	if err != nil {
		return err
	}
	pages, client := reconPages()
	defer pages.Close()
	res, err := osint.NewNetworkClient(client, pages).
		Networks(cmdContext(cmd), queries, reconSources)
	if err != nil {
		return usageErrorf("%v", err)
	}
	return reconResult(reconASNShaping, format, queries, res, osint.Network.Value).emit(cmd)
}

// --- related ---

var reconRelatedCmd = &cobra.Command{
	Use:   "related [domain|org|tracking-id...|-]",
	Short: "Find and grade other domains that may have the same owner",
	Long: `Look for domains connected to a domain or an organization name:

  certs      certificates issued to the company, whose name is read from the domain's
             own certificates or given with --name; and names sharing a certificate
  whois      reverse WHOIS on ViewDNS.info; also takes a registrant email
  builtwith  domains that carried the same analytics or ad identifiers; also takes
             one identifier, such as UA-12345678 or GTM-ABC123

Each domain is then checked in public DNS and RDAP and graded:

  confirmed  two or more strong signals: the same registrant, nameservers or mail
             servers under the domain, or the same vendor verification token
  likely     one strong signal, or two supporting ones
  possible   one supporting signal
  lapsed     it has no nameservers

These are leads, not scope: customers of one agency or host also share
certificates and tags. The evidence field says what connects each pair.

crt.sh is slow and asked one request at a time, so a domain can take a few
minutes; --name saves most of that. ViewDNS often refuses automated visitors. Set
` + osint.ViewDNSKeyEnv + ` to use its API.`,
	Example: "  vigolium recon related example.com -j\n" +
		"  vigolium recon related example.com --name 'Example, Inc.' --min-grade likely\n" +
		"  vigolium recon related UA-12345678 --no-verify\n" +
		"  vigolium recon related 'Example Inc' --sources certs --no-verify",
	RunE: withInterruptContext(runReconRelated),
}

var reconRelatedShaping = rowShaping{path: "recon related", defaultTSV: []string{"domain", "grade", "evidence", "registrar", "query"}}

// reconRelatedExtras are `recon related -j`'s top-level keys.
type reconRelatedExtras struct {
	reconExtras
	// Names are the company names whose certificates were searched.
	Names []string `json:"names"`
	// SimilarNames are other registered company names to consider for --name;
	// unrelated companies match too.
	SimilarNames []string `json:"similar_names"`
}

func runReconRelated(cmd *cobra.Command, args []string) error {
	format, err := reconRelatedShaping.prepare(cmd)
	if err != nil {
		return err
	}
	minGrade := slices.Index(osint.Grades, strings.ToLower(reconMinGrade))
	if minGrade < 0 {
		return usageErrorf("--min-grade must be one of %s, got %q", strings.Join(osint.Grades, ", "), reconMinGrade)
	}
	if reconMaxDomains < 1 {
		return usageErrorf("--max-domains must be >= 1, got %d", reconMaxDomains)
	}
	queries, err := reconInput(args, reconVerbatim)
	if err != nil {
		return err
	}
	if len(reconNames) > 0 && len(queries) > 1 {
		return usageErrorf("--name applies to one domain, got %d", len(queries))
	}
	pages, _ := reconPages()
	defer pages.Close()
	// crt.sh takes up to half a minute for one answer.
	client := harvester.NewHTTPClient(cmp.Or(reconTimeout, 90*time.Second), globalProxy)
	res, err := osint.NewRelatedClient(client, pages).Related(cmdContext(cmd), queries, osint.RelatedOptions{
		Sources: reconSources, Names: reconNames, NoVerify: reconNoVerify, Max: reconMaxDomains,
	})
	if err != nil {
		return usageErrorf("%v", err)
	}
	res.Items = slices.DeleteFunc(res.Items, func(r osint.RelatedDomain) bool { return slices.Index(osint.Grades, r.Grade) > minGrade })
	if !globalJSON && !globalSilent {
		if len(res.Names) > 0 {
			fmt.Fprintf(os.Stderr, "%s searched certificates issued to: %s\n", terminal.InfoSymbol(), strings.Join(res.Names, "; "))
		}
		if len(res.SimilarNames) > 0 {
			fmt.Fprintf(os.Stderr, "%s similar registered names, for --name if they are yours: %s\n", terminal.InfoSymbol(), strings.Join(res.SimilarNames, "; "))
		}
	}
	out := reconResult(reconRelatedShaping, format, queries, &res.Result, func(r osint.RelatedDomain) string { return r.Domain })
	out.more = []envOpt{withExtra("names", append([]string{}, res.Names...)), withExtra("similar_names", append([]string{}, res.SimilarNames...))}
	return out.emit(cmd)
}

// --- code ---

var reconCodeCmd = &cobra.Command{
	Use:   "code [text...|-]",
	Short: "Search public code, gists and packages for a domain, key prefix or other text",
	Long: `Search public code and packages for each text, matched literally:

  code       grep.app, Sourcegraph, GitHub's code search, gists
  packages   the files inside npm and PyPI packages and Chrome extensions
  text       Hugging Face files, Stack Overflow posts
  names      GitHub, GitLab, Bitbucket, Codeberg and Gitee repositories, Docker
             Hub images, Postman workspaces, Hugging Face models and datasets

The last group finds names and descriptions. It is asked for the company part of a
domain, "example" for example.com, and its rows have no path. Only GitHub's code
search needs a token: GITHUB_TOKEN, or the github entry of subfinder's
provider-config.yaml. grep.app returns its best 10 files only.

Plain output is the URLs, printed as they arrive; -j has the matching lines.`,
	Example: "  vigolium recon code example.com\n" +
		"  vigolium recon code example.com --sources npm,pypi,chromewebstore -j\n" +
		"  vigolium recon code org:example --sources githubrepos\n" +
		"  vigolium recon code 'api.example.com' --sources github --max-pages 5 -j",
	RunE: withInterruptContext(runReconCode),
}

var reconCodeShaping = rowShaping{path: "recon code", defaultTSV: []string{"repo", "path", "url", "source"}}

func runReconCode(cmd *cobra.Command, args []string) error {
	format, err := reconCodeShaping.prepare(cmd)
	if err != nil {
		return err
	}
	if reconPagesMax < 1 {
		return usageErrorf("--max-pages must be >= 1, got %d", reconPagesMax)
	}
	queries, err := reconInput(args, reconVerbatim)
	if err != nil {
		return err
	}
	cfg, err := osint.LoadToolConfig(osint.ToolSubfinder, reconProviderConfig)
	if err != nil {
		return err
	}
	line := reconPrinter(format)
	res, err := osint.NewCodeClient(reconClient(), osint.GitHubTokens(cfg)).
		CodeSearch(cmdContext(cmd), queries, reconSources, reconPagesMax, func(m osint.CodeMatch) { line(m.URL) })
	if err != nil {
		return usageErrorf("%v", err)
	}
	return reconResult(reconCodeShaping, format, queries, res, nil).emit(cmd)
}

// --- keys ---

var reconKeysCmd = &cobra.Command{
	Use:   "keys",
	Short: "Show which subfinder and uncover config files and keys were found",
	Long: `List the config files of subfinder and uncover that recon reads, and the
providers each has keys for. Key values are never printed.

Both the default directory of each tool (on macOS ~/Library/Application Support/<tool>)
and ~/.config/<tool> are read. For each provider, the most recently changed file
that has a key for it wins.`,
	Args: cobra.NoArgs,
	RunE: runReconKeys,
}

var reconKeysShaping = rowShaping{path: "recon keys", defaultTSV: []string{"tool", "provider", "keys", "from"}}

// reconKey is one provider with a usable key.
type reconKey struct {
	Tool     string `json:"tool"`
	Provider string `json:"provider"`
	Keys     int    `json:"keys"`
	// From is the file the keys come from, or "environment".
	From string `json:"from"`
}

// reconKeysExtras are `recon keys -j`'s top-level keys.
type reconKeysExtras struct {
	Files []osint.ConfigFile `json:"files"`
	// SearchedDirs are where the files were looked for.
	SearchedDirs []string `json:"searched_dirs"`
}

func runReconKeys(cmd *cobra.Command, _ []string) error {
	format, err := reconKeysShaping.prepare(cmd)
	if err != nil {
		return err
	}
	items, x := []reconKey{}, reconKeysExtras{Files: []osint.ConfigFile{}}
	for _, tool := range []string{osint.ToolSubfinder, osint.ToolUncover} {
		cfg, err := osint.LoadToolConfig(tool, "")
		if err != nil {
			return err
		}
		keys := osint.SubfinderKeys(cfg)
		if tool == osint.ToolUncover {
			if keys, err = osint.UncoverKeys(cfg); err != nil {
				return err
			}
		}
		x.Files = append(x.Files, cfg.Files...)
		x.SearchedDirs = append(x.SearchedDirs, osint.ConfigDirs(tool)...)
		for name, k := range keys {
			from := cfg.ProviderFrom[name]
			if !slices.Equal(k, cfg.Providers[name]) {
				from = strings.TrimPrefix(from+" + environment", " + ")
			}
			items = append(items, reconKey{Tool: tool, Provider: name, Keys: len(k), From: from})
		}
	}
	slices.SortFunc(items, func(a, b reconKey) int {
		return strings.Compare(a.Tool+"\x00"+a.Provider, b.Tool+"\x00"+b.Provider)
	})
	switch {
	case globalJSON:
		rows, err := reconKeysShaping.apply(items)
		if err != nil {
			return err
		}
		return emitRead(cmd, "", rows, int64(len(items)), 0, len(items), withExtra("files", x.Files), withExtra("searched_dirs", x.SearchedDirs))
	case format == "tsv":
		return reconKeysShaping.emitTSV(items)
	}
	if len(x.Files) == 0 {
		fmt.Printf("%s no subfinder or uncover config found in:\n", terminal.InfoSymbol())
		for _, d := range x.SearchedDirs {
			fmt.Println("  " + d)
		}
	}
	for _, f := range x.Files {
		names := strings.Join(f.Entries, ", ")
		if names == "" {
			names = "empty"
		}
		fmt.Printf("%s %s\n  %s: %s\n", terminal.BoldCyan(f.Tool), f.Path, f.Kind, names)
	}
	if len(items) > 0 {
		fmt.Println("\nKeys in use:")
	}
	for _, k := range items {
		fmt.Printf("  %-10s %-16s %s  %s\n", k.Tool, k.Provider, strconv.Itoa(k.Keys), terminal.Gray(k.From))
	}
	return nil
}

// --- web ---

var reconWebCmd = &cobra.Command{
	Use:   "web [query...|-]",
	Short: "Search the web on ten engines at once, without a key",
	Long: `Run each query on Google, Bing, DuckDuckGo, Brave, Startpage, Mojeek, Ecosia,
Yahoo, Qwant and Yandex, side by side. A query is passed as written, so operators
such as "site:" and quotes work; quote it for the shell. --site runs every query
once per site.

The result pages are read with a plain request where that works, else in the
installed Chrome, headless. Vigolium does not solve challenges: an engine that asks
for one is listed in source_errors. That depends on your network and is common from
cloud servers.`,
	Example: "  vigolium recon web '\"example.com\" password filetype:xlsx'\n" +
		"  vigolium recon web '\"example.com\"' --site pastebin.com,trello.com,notion.site\n" +
		"  vigolium recon web '\"Example Inc\" confidential' --engine bing,yahoo --max-pages 5 -j",
	RunE: withInterruptContext(runReconWeb),
}

var (
	reconWebShaping = rowShaping{path: "recon web", defaultTSV: []string{"url", "title", "source"}}
	reconWebSites   []string
	reconWebPages   int
)

func runReconWeb(cmd *cobra.Command, args []string) error {
	format, err := reconWebShaping.prepare(cmd)
	if err != nil {
		return err
	}
	if reconWebPages < 1 {
		return usageErrorf("--max-pages must be >= 1, got %d", reconWebPages)
	}
	queries, err := reconInput(args, reconVerbatim)
	if err != nil {
		return err
	}
	if len(reconWebSites) > 0 {
		var each []string
		for _, q := range queries {
			for _, s := range reconWebSites {
				each = append(each, q+" site:"+strings.TrimSpace(s))
			}
		}
		queries = each
	}
	reconTimeout = cmp.Or(reconTimeout, 20*time.Second)
	pages, _ := reconPages()
	defer pages.Close()
	line := reconPrinter(format)
	res, err := osint.WebSearch(cmdContext(cmd), pages, queries, reconEngines, reconWebPages, func(h osint.WebHit) { line(h.URL) })
	if err != nil {
		return usageErrorf("%v", err)
	}
	return reconResult(reconWebShaping, format, queries, res, nil).emit(cmd)
}

func init() {
	reconCmd.AddCommand(reconSubsCmd, reconSearchCmd, reconPortsCmd, reconASNCmd, reconRelatedCmd, reconCodeCmd, reconWebCmd, reconKeysCmd)

	registerReconFlags(reconSubsCmd, "domains", "Time to wait for one request (default subfinder's config, else 30s)")
	f := reconSubsCmd.Flags()
	f.StringSliceVar(&reconSources, "sources", nil, "Only these sources (comma-separated)")
	f.StringSliceVar(&reconExclude, "exclude-sources", nil, "Leave these sources out (comma-separated)")
	f.BoolVar(&reconAll, "all", false, "Also use the sources subfinder leaves out by default as slow")
	f.StringVar(&reconProviderConfig, "provider-config", "", "subfinder "+providerConfigUsage)
	f.DurationVar(&reconMaxTime, "max-time", 0, "Time one source may spend on one domain (default subfinder's config, else 3m)")

	registerReconFlags(reconSearchCmd, "queries", "Time to wait for one request (default uncover's config, else 30s)")
	f = reconSearchCmd.Flags()
	f.StringSliceVarP(&reconEngines, "engine", "e", nil, "Engines to ask (comma-separated), or all for every one with a key: "+strings.Join(osint.Engines(), ", "))
	f.IntVar(&reconLimit, "limit", 0, "Results per engine and query (default uncover's config, else 100)")
	f.StringVar(&reconProviderConfig, "provider-config", "", "uncover "+providerConfigUsage)

	registerReconFlags(reconPortsCmd, "addresses or CIDR ranges", reconRequestTimeout)
	reconPortsCmd.Flags().BoolVar(&reconHosts, "hostnames", false, "Print the hostnames seen on the addresses instead of ip:port")

	registerReconPageFlags(reconASNCmd, "AS numbers, addresses or organization names", osint.NetworkSources)

	registerReconPageFlags(reconRelatedCmd, "domains, organization names or tracking ids", osint.RelatedSources)
	f = reconRelatedCmd.Flags()
	f.StringArrayVar(&reconNames, "name", nil, "Company name to search certificates for, instead of the one on the domain's certificates (repeatable)")
	f.BoolVar(&reconNoVerify, "no-verify", false, "Skip the DNS and RDAP checks")
	f.StringVar(&reconMinGrade, "min-grade", osint.GradeLapsed, "Leave out domains graded below this: "+strings.Join(osint.Grades, ", "))
	f.IntVar(&reconMaxDomains, "max-domains", 200, "Check at most this many domains in DNS and RDAP, best supported first")

	registerReconFlags(reconCodeCmd, "texts", reconRequestTimeout)
	registerReconSources(reconCodeCmd, osint.CodeSources)
	f = reconCodeCmd.Flags()
	f.IntVar(&reconPagesMax, "max-pages", 3, "Result pages to read per source and text")
	f.StringVar(&reconProviderConfig, "provider-config", "", "subfinder "+providerConfigUsage)

	registerReconFlags(reconWebCmd, "queries", "Time to wait for one result page (default 20s)")
	f = reconWebCmd.Flags()
	f.StringSliceVarP(&reconEngines, "engine", "e", nil, "Only these engines (comma-separated): "+strings.Join(osint.WebEngines, ", "))
	f.StringSliceVar(&reconWebSites, "site", nil, "Run every query once for each of these sites (comma-separated)")
	f.IntVar(&reconWebPages, "max-pages", 1, "Result pages to read per engine and query")
	f.BoolVar(&reconNoBrowser, "no-browser", false, "Use plain requests only; most engines then refuse")

	registerRowShapingFlags(reconKeysCmd.Flags())
	registerTSVFlags(reconKeysCmd.Flags())
}
