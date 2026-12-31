package osint

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	fileutil "github.com/projectdiscovery/utils/file"
	"gopkg.in/yaml.v3"
)

// Tool names, which are also the names of their config directories.
const (
	ToolSubfinder = "subfinder"
	ToolUncover   = "uncover"
)

const (
	flagConfigName     = "config.yaml"
	providerConfigName = "provider-config.yaml"
)

// ConfigFile is one config file of a ProjectDiscovery tool that was read.
type ConfigFile struct {
	Tool string `json:"tool"`
	// Kind is "providers" (API keys) or "flags" (flag defaults).
	Kind string `json:"kind"`
	Path string `json:"path"`
	// Entries names the providers with a key, or the flags set, in this file.
	// Never a value.
	Entries []string `json:"entries"`

	modTime time.Time
	values  map[string]any
}

// ToolConfig is the merged configuration of one tool.
type ToolConfig struct {
	Tool string
	// Files are the files that were read, newest first.
	Files []ConfigFile
	// Providers maps a lowercase provider name to its keys, exactly as the tool
	// spells them ("email:key" for fofa, and so on).
	Providers map[string][]string
	// ProviderFrom names the file each provider's keys were taken from.
	ProviderFrom map[string]string

	flags map[string]any
}

// ConfigDirs lists where tool keeps its config on this machine, the tool's own
// default first. That default is os.UserConfigDir()/<tool>, which on macOS is
// ~/Library/Application Support. Releases from before it used ~/.config on
// every platform, and people still keep files there, so it is read as well.
func ConfigDirs(tool string) []string {
	var dirs []string
	add := func(base string) {
		if base == "" {
			return
		}
		if d := filepath.Join(base, tool); !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	if d, err := os.UserConfigDir(); err == nil {
		add(d)
	}
	add(os.Getenv("XDG_CONFIG_HOME"))
	if home, err := os.UserHomeDir(); err == nil {
		add(filepath.Join(home, ".config"))
	}
	return dirs
}

// LoadToolConfig finds and merges tool's config files.
//
// A provider set in several files takes its keys from the most recently
// modified one: a file edited last month is likelier to hold a working key than
// one from two years ago, whichever directory it is in. An empty entry (the
// template the tools write on first run) never hides a filled one.
//
// providerFile, when set, is the only provider file read, and it must exist. So
// is the file named by the tool's own environment variable or by
// `provider-config` in its config.yaml. A discovered file that cannot be parsed
// is an error rather than a silent absence of keys.
func LoadToolConfig(tool, providerFile string) (*ToolConfig, error) {
	cfg := &ToolConfig{
		Tool:         tool,
		Providers:    map[string][]string{},
		ProviderFrom: map[string]string{},
		flags:        map[string]any{},
	}

	flagFiles := discover(tool, flagConfigName, pinnedByEnv(tool, "CONFIG"))
	flagDocs, err := readAll(tool, "flags", flagFiles)
	if err != nil {
		return nil, err
	}
	for _, f := range flagDocs {
		for k, v := range f.values {
			if _, taken := cfg.flags[k]; !taken {
				cfg.flags[k] = v
			}
		}
	}

	if providerFile == "" {
		providerFile = pinnedByEnv(tool, "PROVIDER_CONFIG")
	}
	if providerFile == "" {
		// Named as each tool's flags spell it.
		providerFile = expandHome(cfg.flagString("provider-config", "provider", "pc"))
	}
	if providerFile != "" {
		if _, err := os.Stat(providerFile); err != nil {
			return nil, fmt.Errorf("%s provider config: %w", tool, err)
		}
	}
	providerDocs, err := readAll(tool, "providers", discover(tool, providerConfigName, providerFile))
	if err != nil {
		return nil, err
	}
	for _, f := range providerDocs {
		for name, v := range f.values {
			keys := stringList(v)
			if _, taken := cfg.Providers[name]; taken || len(keys) == 0 {
				continue
			}
			cfg.Providers[name] = keys
			cfg.ProviderFrom[name] = f.Path
		}
	}
	cfg.Files = append(providerDocs, flagDocs...)
	return cfg, nil
}

// pinnedByEnv returns the file subfinder's own environment variables name.
// uncover has none.
func pinnedByEnv(tool, suffix string) string {
	if tool != ToolSubfinder {
		return ""
	}
	return os.Getenv("SUBFINDER_" + suffix)
}

// discover lists the candidate paths for one file: the pinned one alone, or
// every config directory's copy.
func discover(tool, name, pinned string) []string {
	if pinned != "" {
		return []string{pinned}
	}
	var out []string
	for _, d := range ConfigDirs(tool) {
		out = append(out, filepath.Join(d, name))
	}
	return out
}

// readAll parses the paths that exist, newest first. Two paths to one file (a
// symlinked directory) are read once.
func readAll(tool, kind string, paths []string) ([]ConfigFile, error) {
	var (
		out   []ConfigFile
		infos []os.FileInfo
	)
	for _, p := range paths {
		info, err := os.Stat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s config: %w", tool, err)
		}
		if slices.ContainsFunc(infos, func(o os.FileInfo) bool { return os.SameFile(o, info) }) {
			continue
		}
		infos = append(infos, info)
		values, err := readYAMLMap(p)
		if err != nil {
			return nil, fmt.Errorf("%s config %s: %w", tool, p, err)
		}
		f := ConfigFile{Tool: tool, Kind: kind, Path: p, Entries: []string{}, modTime: info.ModTime(), values: values}
		for k, v := range values {
			if kind == "flags" || len(stringList(v)) > 0 {
				f.Entries = append(f.Entries, k)
			}
		}
		slices.Sort(f.Entries)
		out = append(out, f)
	}
	slices.SortStableFunc(out, func(a, b ConfigFile) int { return b.modTime.Compare(a.modTime) })
	return out, nil
}

// yamlValue matches the token yaml.v3 quotes in a type error, which in these
// files can be a key.
var yamlValue = regexp.MustCompile("`[^`]*`")

// readYAMLMap decodes a YAML mapping with lowercase keys, expanding $NAME values
// from the environment as subfinder does. An empty or comment-only file is an
// empty map. Errors never quote the file's content.
func readYAMLMap(path string) (map[string]any, error) {
	r, err := fileutil.SubstituteConfigFromEnvVars(path)
	if err != nil {
		return nil, err
	}
	raw := map[string]any{}
	if err := yaml.NewDecoder(r).Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return nil, errors.New(yamlValue.ReplaceAllString(err.Error(), "<value>"))
	}
	out := make(map[string]any, len(raw))
	for k, v := range raw {
		if v != nil {
			out[strings.ToLower(k)] = v
		}
	}
	return out, nil
}

// stringList reads a YAML scalar or list as its non-empty strings.
func stringList(v any) []string {
	var out []string
	add := func(x any) {
		if x == nil {
			return
		}
		if s := strings.TrimSpace(fmt.Sprint(x)); s != "" {
			out = append(out, s)
		}
	}
	if list, ok := v.([]any); ok {
		for _, x := range list {
			add(x)
		}
		return out
	}
	add(v)
	return out
}

// flagString, flagInt, flagBool and flagList read a flag default under any of
// its spellings (long name, then short).
func (c *ToolConfig) flagString(names ...string) string {
	if l := c.flagList(names...); len(l) > 0 {
		return l[0]
	}
	return ""
}

func (c *ToolConfig) flagInt(names ...string) int {
	n, _ := strconv.Atoi(c.flagString(names...))
	return n
}

func (c *ToolConfig) flagBool(names ...string) bool {
	b, _ := strconv.ParseBool(c.flagString(names...))
	return b
}

// flagList also splits comma-separated scalars, as the tools' flags do.
func (c *ToolConfig) flagList(names ...string) []string {
	for _, n := range names {
		v, ok := c.flags[n]
		if !ok {
			continue
		}
		var out []string
		for _, s := range stringList(v) {
			for part := range strings.SplitSeq(s, ",") {
				if part = strings.TrimSpace(part); part != "" {
					out = append(out, part)
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func expandHome(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	return p
}
