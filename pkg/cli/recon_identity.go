package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vigolium/vigolium/pkg/osint"
)

var (
	reconOnly       []string
	reconMax        int
	reconConfirmed  bool
	reconNames      []string
	reconNoVerify   bool
	reconMinGrade   string
	reconMaxDomains int
)

// --- tenant ---

var reconTenantCmd = &cobra.Command{
	Use:   "tenant [domain...|-]",
	Short: "Find a domain's Microsoft 365, Okta and Auth0 tenants",
	Long: `Ask the identity providers whether each domain has a tenant. Microsoft confirms
its own and names the provider a federated domain signs in with. An Okta or Auth0
tenant found by the domain's name alone is a name-match: another company may own
it. The domain itself is not contacted.

Plain output is domain, provider and tenant, separated by tabs.`,
	Example: "  vigolium recon tenant example.com\n" +
		"  vigolium recon tenant -T domains.txt --confirmed -j",
	RunE: withInterruptContext(runReconTenant),
}

var reconTenantShaping = rowShaping{path: "recon tenant", defaultTSV: []string{"domain", "provider", "tenant", "type", "brand", "region", "sign_in", "confidence"}}

func runReconTenant(cmd *cobra.Command, args []string) error {
	format, err := reconTenantShaping.prepare(cmd)
	if err != nil {
		return err
	}
	domains, err := reconInput(args, hostOfNameOrURL)
	if err != nil {
		return err
	}
	res, err := osint.Tenants(cmdContext(cmd), reconClient(), domains, reconSources)
	if err != nil {
		return usageErrorf("%v", err)
	}
	if reconConfirmed {
		res.Items = slices.DeleteFunc(res.Items, func(t osint.Tenant) bool { return t.Confidence != "confirmed" })
	}
	return reconOutput[osint.Tenant]{
		shaping: reconTenantShaping, format: format, items: res.Items,
		value:  func(t osint.Tenant) string { return strings.Join([]string{t.Domain, t.Provider, t.Tenant}, "\t") },
		extras: reconExtras{Queries: domains, Sources: res.Sources, SourceErrors: res.Errors, asked: len(domains) * len(res.Sources)},
	}.emit(cmd)
}

// --- dns ---

var reconDNSCmd = &cobra.Command{
	Use:   "dns [domain...|-]",
	Short: "Read mail protection and vendors from a domain's DNS",
	Long: `Say what each domain's public DNS gives away:

  email             can mail from the domain be forged: protected, subdomains-spoofable,
                    spoofable, or no-mail (no MX, SPF or DMARC)
  spf               DNS lookups the SPF record costs (over 10 it is invalid)
  spf-dead-include  an included name that does not exist, and may be registrable
  mail, dkim        who runs and sends its mail
  caa               who may issue its certificates
  saas              vendors it verified itself with

Queries go to Google's and Cloudflare's public DNS over HTTPS. Nothing is stored;
to resolve and store plain records use 'vigolium dns'.

Plain output is domain, type and value, separated by tabs.`,
	Example: "  vigolium recon dns example.com\n" +
		"  vigolium recon dns -T domains.txt --only email,saas --format tsv",
	RunE: withInterruptContext(runReconDNS),
}

var reconDNSShaping = rowShaping{path: "recon dns", defaultTSV: []string{"domain", "type", "value", "detail", "record"}}

func runReconDNS(cmd *cobra.Command, args []string) error {
	format, err := reconDNSShaping.prepare(cmd)
	if err != nil {
		return err
	}
	for i, t := range reconOnly {
		reconOnly[i] = strings.ToLower(strings.TrimSpace(t))
		if !slices.Contains(osint.DNSFactTypes, reconOnly[i]) {
			return usageErrorf("--only: unknown type %q (want %s)", t, strings.Join(osint.DNSFactTypes, ", "))
		}
	}
	domains, err := reconInput(args, hostOfNameOrURL)
	if err != nil {
		return err
	}
	res := osint.DNSFacts(cmdContext(cmd), reconClient(), domains)
	if len(reconOnly) > 0 {
		res.Items = slices.DeleteFunc(res.Items, func(f osint.DNSFact) bool { return !slices.Contains(reconOnly, f.Type) })
	}
	return reconOutput[osint.DNSFact]{
		shaping: reconDNSShaping, format: format, items: res.Items,
		value:  func(f osint.DNSFact) string { return strings.Join([]string{f.Domain, f.Type, f.Value}, "\t") },
		extras: reconExtras{Queries: domains, Sources: res.Sources, SourceErrors: res.Errors, asked: len(domains)},
	}.emit(cmd)
}

// --- ptr ---

var reconPTRCmd = &cobra.Command{
	Use:   "ptr [ip|cidr...|-]",
	Short: "List the hostnames addresses point back to",
	Long: `Look up the PTR record of each address, or of every address in a CIDR range,
through public DNS over HTTPS. Nothing is sent to the addresses.`,
	Example: "  vigolium recon ptr 192.0.2.0/24\n" +
		"  vigolium recon asn AS64500 --sources ripestat | vigolium recon ptr - --max 20000 --format tsv",
	RunE: withInterruptContext(runReconPTR),
}

var reconPTRShaping = rowShaping{path: "recon ptr", defaultTSV: []string{"ip", "hostname"}}

func runReconPTR(cmd *cobra.Command, args []string) error {
	format, err := reconPTRShaping.prepare(cmd)
	if err != nil {
		return err
	}
	if reconMax < 1 || reconMax > osint.MaxPortTargets {
		return usageErrorf("--max must be between 1 and %d, got %d", osint.MaxPortTargets, reconMax)
	}
	queries, err := reconInput(args, reconVerbatim)
	if err != nil {
		return err
	}
	addrs, err := osint.PortTargets(queries)
	if err != nil {
		return usageErrorf("%v", err)
	}
	if len(addrs) > reconMax {
		return usageErrorf("%d addresses to look up, over --max %d", len(addrs), reconMax)
	}
	stream := !globalJSON && format != "tsv"
	printed := map[string]bool{}
	res := osint.ReverseDNS(cmdContext(cmd), reconClient(), addrs, func(r osint.PTRRecord) {
		if stream && !printed[r.Hostname] {
			printed[r.Hostname] = true
			fmt.Println(r.Hostname)
		}
	})
	return reconOutput[osint.PTRRecord]{
		shaping: reconPTRShaping, format: format, items: res.Items, streamed: true,
		extras: reconExtras{Queries: queries, Sources: res.Sources, SourceErrors: res.Errors, asked: len(addrs)},
	}.emit(cmd)
}

// --- apps ---

var reconAppsCmd = &cobra.Command{
	Use:   "apps [domain...|-]",
	Short: "Find the Android apps and sites a domain vouches for",
	Long: `Ask Google's Digital Asset Links service which Android apps, and which other
sites, each domain declares as its own. A bare domain is asked with www too.

Google reads /.well-known/assetlinks.json on the domain to answer. This machine
does not contact it.`,
	Example: "  vigolium recon apps example.com\n" +
		"  vigolium recon apps -T domains.txt -j",
	RunE: withInterruptContext(runReconApps),
}

var reconAppsShaping = rowShaping{path: "recon apps", defaultTSV: []string{"site", "platform", "app", "relations"}}

func runReconApps(cmd *cobra.Command, args []string) error {
	format, err := reconAppsShaping.prepare(cmd)
	if err != nil {
		return err
	}
	domains, err := reconInput(args, hostOfNameOrURL)
	if err != nil {
		return err
	}
	res := osint.LinkedApps(cmdContext(cmd), reconClient(), domains)
	return reconOutput[osint.LinkedApp]{
		shaping: reconAppsShaping, format: format, items: res.Items, value: func(a osint.LinkedApp) string { return a.App },
		extras: reconExtras{Queries: domains, Sources: res.Sources, SourceErrors: res.Errors, asked: len(domains)},
	}.emit(cmd)
}

func init() {
	reconCmd.AddCommand(reconTenantCmd, reconDNSCmd, reconPTRCmd, reconAppsCmd)
	const timeoutUsage = "Time to wait for one request (default 30s)"

	registerReconFlags(reconTenantCmd, "domains")
	f := reconTenantCmd.Flags()
	f.StringSliceVar(&reconSources, "sources", nil, "Only these sources (comma-separated): "+strings.Join(osint.TenantSources, ", "))
	f.BoolVar(&reconConfirmed, "confirmed", false, "Leave out tenants matched by name only")
	f.DurationVar(&reconTimeout, "timeout", 0, timeoutUsage)

	registerReconFlags(reconDNSCmd, "domains")
	f = reconDNSCmd.Flags()
	f.StringSliceVar(&reconOnly, "only", nil, "Only these types (comma-separated): "+strings.Join(osint.DNSFactTypes, ", "))
	f.DurationVar(&reconTimeout, "timeout", 0, timeoutUsage)

	registerReconFlags(reconPTRCmd, "addresses or CIDR ranges")
	f = reconPTRCmd.Flags()
	f.IntVar(&reconMax, "max", 4096, "Refuse to look up more addresses than this")
	f.DurationVar(&reconTimeout, "timeout", 0, timeoutUsage)

	registerReconFlags(reconAppsCmd, "domains")
	reconAppsCmd.Flags().DurationVar(&reconTimeout, "timeout", 0, timeoutUsage)
}
