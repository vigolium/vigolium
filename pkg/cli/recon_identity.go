package cli

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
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
	reconOnlyCDN    bool
	reconExcludeCDN bool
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
	out := reconResult(reconTenantShaping, format, domains, res, func(t osint.Tenant) string {
		return strings.Join([]string{t.Domain, t.Provider, t.Tenant}, "\t")
	})
	out.extras.asked = len(domains) * len(res.Sources)
	return out.emit(cmd)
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
	out := reconResult(reconDNSShaping, format, domains, res, func(f osint.DNSFact) string {
		return strings.Join([]string{f.Domain, f.Type, f.Value}, "\t")
	})
	out.extras.asked = len(domains)
	return out.emit(cmd)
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
	line := reconPrinter(format)
	res := osint.ReverseDNS(cmdContext(cmd), reconClient(), addrs, func(r osint.PTRRecord) { line(r.Hostname) })
	out := reconResult(reconPTRShaping, format, queries, res, nil)
	out.extras.asked = len(addrs)
	return out.emit(cmd)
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
	out := reconResult(reconAppsShaping, format, domains, res, func(a osint.LinkedApp) string { return a.App })
	out.extras.asked = len(domains)
	return out.emit(cmd)
}

// --- cdn, cluster ---

// reconAddrOrHost keeps an address or CIDR range and reduces anything else (a
// URL, host:port, ip:port) to its host.
func reconAddrOrHost(s string) string {
	if a, err := netip.ParseAddrPort(s); err == nil {
		return a.Addr().String()
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return s
	}
	return hostOfNameOrURL(s)
}

var reconCDNCmd = &cobra.Command{
	Use:   "cdn [ip|cidr|domain...|-]",
	Short: "Tell CDN and web firewall addresses from possible origin servers",
	Long: `Say whose network each address is in: cdn, waf (web firewall), cloud (hosting, so
the address can be the origin itself) or none. The providers' published ranges
are built in, so an address is checked offline; a domain or URL is resolved in
public DNS first. Nothing is sent to the target.

Plain output is ip, kind, provider and what it was given as, separated by tabs.
With --only-cdn or --exclude-cdn it is the addresses alone.`,
	Example: "  vigolium recon cdn 1.1.1.1 www.example.com\n" +
		"  vigolium recon subs example.com | vigolium recon cdn - --exclude-cdn > origins.txt",
	RunE: withInterruptContext(runReconCDN),
}

var reconCDNShaping = rowShaping{path: "recon cdn", defaultTSV: []string{"ip", "kind", "provider", "query"}}

func runReconCDN(cmd *cobra.Command, args []string) error {
	format, err := reconCDNShaping.prepare(cmd)
	if err != nil {
		return err
	}
	if reconOnlyCDN && reconExcludeCDN {
		return usageErrorf("--only-cdn and --exclude-cdn cannot be used together")
	}
	queries, err := reconInput(args, reconAddrOrHost)
	if err != nil {
		return err
	}
	res, err := osint.Edges(cmdContext(cmd), reconClient(), queries)
	if err != nil {
		return usageErrorf("%v", err)
	}
	value := func(e osint.EdgeAddr) string { return strings.Join([]string{e.IP, e.Kind, e.Provider, e.Query}, "\t") }
	if reconOnlyCDN || reconExcludeCDN {
		res.Items = slices.DeleteFunc(res.Items, func(e osint.EdgeAddr) bool { return e.Fronted() != reconOnlyCDN })
		value = func(e osint.EdgeAddr) string { return e.IP }
	}
	return reconResult(reconCDNShaping, format, queries, res, value).emit(cmd)
}

var reconClusterCmd = &cobra.Command{
	Use:   "cluster [ip|cidr|domain...|-]",
	Short: "Group addresses by the network that announces them",
	Long: `Group addresses by AS, the largest group first, to see which hosting providers and
own networks a target uses. A domain or URL is resolved in public DNS first.

The AS table (11 MB, iptoasn.com) is downloaded once a week and kept in
~/.cache/vigolium. Addresses are looked up in it offline.

Plain output is AS number, address count and organization, separated by tabs; -j
lists the addresses and domains of each group.`,
	Example: "  vigolium recon cluster 1.1.1.1 8.8.8.8\n" +
		"  vigolium recon subs example.com | vigolium recon cluster - -j",
	RunE: withInterruptContext(runReconCluster),
}

var reconClusterShaping = rowShaping{path: "recon cluster", defaultTSV: []string{"asn", "count", "org", "country"}}

func runReconCluster(cmd *cobra.Command, args []string) error {
	format, err := reconClusterShaping.prepare(cmd)
	if err != nil {
		return err
	}
	queries, err := reconInput(args, reconAddrOrHost)
	if err != nil {
		return err
	}
	res, err := osint.Cluster(cmdContext(cmd), reconClient(), queries)
	if err != nil {
		return usageErrorf("%v", err)
	}
	return reconResult(reconClusterShaping, format, queries, res, func(c osint.AddressCluster) string {
		return strings.Join([]string{cmp.Or(c.ASN, "-"), strconv.Itoa(c.Count), cmp.Or(c.Org, "not announced")}, "\t")
	}).emit(cmd)
}

func init() {
	reconCmd.AddCommand(reconTenantCmd, reconDNSCmd, reconPTRCmd, reconAppsCmd, reconCDNCmd, reconClusterCmd)

	registerReconFlags(reconTenantCmd, "domains", reconRequestTimeout)
	registerReconSources(reconTenantCmd, osint.TenantSources)
	reconTenantCmd.Flags().BoolVar(&reconConfirmed, "confirmed", false, "Leave out tenants matched by name only")

	registerReconFlags(reconDNSCmd, "domains", reconRequestTimeout)
	reconDNSCmd.Flags().StringSliceVar(&reconOnly, "only", nil, "Only these types (comma-separated): "+strings.Join(osint.DNSFactTypes, ", "))

	registerReconFlags(reconPTRCmd, "addresses or CIDR ranges", reconRequestTimeout)
	reconPTRCmd.Flags().IntVar(&reconMax, "max", 4096, "Refuse to look up more addresses than this")

	registerReconFlags(reconAppsCmd, "domains", reconRequestTimeout)

	registerReconFlags(reconCDNCmd, "addresses, CIDR ranges or domains", reconRequestTimeout)
	reconCDNCmd.Flags().BoolVar(&reconOnlyCDN, "only-cdn", false, "Keep only CDN and web firewall addresses")
	reconCDNCmd.Flags().BoolVar(&reconExcludeCDN, "exclude-cdn", false, "Leave CDN and web firewall addresses out: possible origin servers")

	registerReconFlags(reconClusterCmd, "addresses, CIDR ranges or domains", reconRequestTimeout)
}
