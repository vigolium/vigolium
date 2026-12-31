package harvester

import "slices"

// SourceKeys carries the API credentials for the keyed harvester sources.
// A source whose credential is empty is skipped by BuildSources rather than
// constructed with no key, mirroring the scan runner's behaviour.
type SourceKeys struct {
	URLScan    string
	VirusTotal string
	// AlienVault is optional: OTX is asked without it too, but has started to
	// answer anonymous callers with 403.
	AlienVault string
	// IntelX is a bare key or subfinder's "<host>:<key>" form.
	IntelX string
	// AnonymousURLScan runs urlscan without a key instead of skipping it. The
	// anonymous tier only searches recent scans.
	AnonymousURLScan bool
}

// sourceTable is every source, in the order help texts list them. Config
// validation, flag help and key lookup all read it.
var sourceTable = []struct {
	name string
	// key is where the source's credential is kept; nil for a keyless source.
	key         func(*SourceKeys) *string
	keyOptional bool
	build       func(key, proxyURL string) Source
}{
	{name: "wayback", build: func(_, proxy string) Source { return NewWaybackSource(proxy) }},
	{name: "commoncrawl", build: func(_, proxy string) Source { return NewCommonCrawlSource(proxy) }},
	{name: "alienvault", key: func(k *SourceKeys) *string { return &k.AlienVault }, keyOptional: true,
		build: func(key, proxy string) Source { return NewAlienVaultSource(key, proxy) }},
	{name: "arquivo", build: func(_, proxy string) Source { return NewArquivoSource(proxy) }},
	{name: "urlscan", key: func(k *SourceKeys) *string { return &k.URLScan },
		build: func(key, proxy string) Source { return NewURLScanSource(key, proxy) }},
	{name: "virustotal", key: func(k *SourceKeys) *string { return &k.VirusTotal },
		build: func(key, proxy string) Source { return NewVirusTotalSource(key, proxy) }},
	{name: "ghostarchive", build: func(_, proxy string) Source { return NewGhostArchiveSource(proxy) }},
	{name: "intelx", key: func(k *SourceKeys) *string { return &k.IntelX },
		build: func(key, proxy string) Source { return NewIntelXSource(key, proxy) }},
}

// SourceNames lists every source.
func SourceNames() []string {
	names := make([]string, len(sourceTable))
	for i, s := range sourceTable {
		names[i] = s.name
	}
	return names
}

// MissingKey reports whether the named source needs a key that k does not have.
func (k SourceKeys) MissingKey(name string) bool {
	i := slices.Index(SourceNames(), name)
	if i < 0 || sourceTable[i].key == nil || sourceTable[i].keyOptional {
		return false
	}
	return *sourceTable[i].key(&k) == "" && (name != "urlscan" || !k.AnonymousURLScan)
}

// HasKey reports whether k has a key for the named source.
func (k SourceKeys) HasKey(name string) bool {
	i := slices.Index(SourceNames(), name)
	return i >= 0 && sourceTable[i].key != nil && *sourceTable[i].key(&k) != ""
}

// FillFrom sets each empty key to the first one found has under the source's
// name.
func (k *SourceKeys) FillFrom(found map[string][]string) {
	for _, s := range sourceTable {
		if s.key == nil || len(found[s.name]) == 0 {
			continue
		}
		if dst := s.key(k); *dst == "" {
			*dst = found[s.name][0]
		}
	}
}

// BuildSources constructs the harvester Source list for the named sources,
// applying proxyURL to each and skipping any source that needs a key and has
// none. Names not recognised as a source are ignored.
//
// This is the single builder shared by the scan runner's external-harvest phase
// (buildExternalHarvesterSource) and the `vigolium kit harvest` utility, so the
// source set the utility offers can never drift from the one the scanner runs.
func BuildSources(names []string, keys SourceKeys, proxyURL string) []Source {
	var sources []Source
	for _, name := range names {
		i := slices.Index(SourceNames(), name)
		if i < 0 || keys.MissingKey(name) {
			continue
		}
		key := ""
		if s := sourceTable[i]; s.key != nil {
			key = *s.key(&keys)
		}
		sources = append(sources, sourceTable[i].build(key, proxyURL))
	}
	return sources
}
