package osint

import (
	"os"
	"slices"
)

// SourceState says whether a source can run as things are configured.
type SourceState string

const (
	SourceFree     SourceState = "free"      // needs no key
	SourceKeyed    SourceState = "key_found" // runs with the key that was found
	SourceNeedsKey SourceState = "needs_key" // needs a key and has none
)

// SourceInfo is one source of a lookup.
type SourceInfo struct {
	Name  string      `json:"name"`
	State SourceState `json:"state"`
	// Optional sources run only when asked for by name or with --all.
	Optional bool `json:"optional"`
	// About says what the name stands for, when it does not say so itself.
	About string `json:"about,omitempty"`
}

var sourceAbout = map[string]string{
	"assetlinks": "Google's Digital Asset Links",
	"cdncheck":   "built-in provider ranges",
	"certs":      "crt.sh",
	"doh":        "public DNS at Google and Cloudflare",
	"grepapp":    "grep.app",
	"internetdb": "Shodan's free InternetDB",
	"iptoasn":    "iptoasn.com, kept in the cache folder",
	"whois":      "ViewDNS reverse WHOIS",
	"apisguru":   "APIs.guru spec directory",
	"hunter":     "hunter.io, not hunter.how",
	"hunterhow":  "hunter.how",
	"searchapi":  "Google through searchapi.io",
	"serply":     "Google through serply.io",
	"tomba":      "tomba.io, <key>:<secret>",
}

// NewSourceInfo describes a source from whether it has a key and has to have one.
func NewSourceInfo(name string, hasKey, needsKey bool) SourceInfo {
	s := SourceInfo{Name: name, State: SourceFree, About: sourceAbout[name]}
	switch {
	case hasKey:
		s.State = SourceKeyed
	case needsKey:
		s.State = SourceNeedsKey
	}
	return s
}

// SubdomainSourceInfo describes every source Subdomains accepts.
func SubdomainSourceInfo(cfg *ToolConfig) []SourceInfo {
	keys := SubfinderKeys(cfg)
	names := SubdomainSources()
	noKey := planSubdomains(names, nil, false, keys).noKey
	byDefault := planSubdomains(nil, nil, false, keys)
	runs := slices.Concat(byDefault.native, byDefault.subfinder, byDefault.noKey)
	out := make([]SourceInfo, len(names))
	for i, n := range names {
		out[i] = NewSourceInfo(n, len(keys[n]) > 0, slices.Contains(noKey, n))
		out[i].Optional = !slices.Contains(runs, n)
	}
	return out
}

// EngineInfo describes every engine Search accepts.
func EngineInfo(cfg *ToolConfig) ([]SourceInfo, error) {
	keys, err := UncoverKeys(cfg)
	if err != nil {
		return nil, err
	}
	var out []SourceInfo
	for _, e := range Engines() {
		out = append(out, NewSourceInfo(e, len(keys[e]) > 0, e != engineInternetDB))
	}
	return out, nil
}

// CodeSourceInfo describes the sources of CodeSearch; cfg is subfinder's.
func CodeSourceInfo(cfg *ToolConfig) []SourceInfo {
	var out []SourceInfo
	for _, s := range CodeSources {
		github := s == "github"
		out = append(out, NewSourceInfo(s, github && len(GitHubTokens(cfg)) > 0, github))
	}
	return out
}

// RelatedSourceInfo describes the sources of Related.
func RelatedSourceInfo() []SourceInfo {
	var out []SourceInfo
	for _, s := range RelatedSources {
		out = append(out, NewSourceInfo(s, s == "whois" && os.Getenv(ViewDNSKeyEnv) != "", false))
	}
	return out
}

// FreeSourceInfo describes sources that need no key.
func FreeSourceInfo(names ...string) []SourceInfo {
	out := make([]SourceInfo, len(names))
	for i, n := range names {
		out[i] = NewSourceInfo(n, false, false)
	}
	return out
}
