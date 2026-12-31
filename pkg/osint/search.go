package osint

import (
	"context"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/uncover"
	"github.com/projectdiscovery/uncover/sources"
	"gopkg.in/yaml.v3"
)

// DefaultEngine is what a search asks when neither the caller nor uncover's
// config.yaml names an engine, as in uncover itself.
const DefaultEngine = "shodan"

// engineInternetDB is Shodan's free per-IP lookup, the one engine without a key.
const engineInternetDB = "shodan-idb"

// SearchOptions configures Search. Zero values fall back to uncover's
// config.yaml, then to the built-in defaults.
type SearchOptions struct {
	Engines []string
	// Limit bounds the results per engine and query.
	Limit   int
	Timeout time.Duration
	Proxy   string
}

// Exposure is one host an engine has indexed.
type Exposure struct {
	IP     string `json:"ip,omitempty"`
	Port   int    `json:"port,omitempty"`
	Host   string `json:"host,omitempty"`
	URL    string `json:"url,omitempty"`
	Source string `json:"source"`
	Query  string `json:"query"`
}

// Value is the exposure as one pipeable token: the URL, else host:port with the
// name preferred over the address.
func (e Exposure) Value() string {
	if e.URL != "" {
		return e.URL
	}
	h := e.Host
	if h == "" {
		h = e.IP
	}
	if h == "" || e.Port == 0 {
		return h
	}
	return net.JoinHostPort(h, strconv.Itoa(e.Port))
}

// SearchResult is the outcome of every query on every engine.
type SearchResult struct {
	Exposures []Exposure
	Engines   []string
	Errors    []SourceError
}

// Engines lists every engine name Search accepts.
func Engines() []string {
	return slices.Sorted(slices.Values((&uncover.Service{}).AllAgents()))
}

// uncoverProvider builds uncover's key set from cfg and the environment
// variables uncover reads.
func uncoverProvider(cfg *ToolConfig) (*sources.Provider, error) {
	raw, err := yaml.Marshal(cfg.Providers)
	if err != nil {
		return nil, err
	}
	p := &sources.Provider{}
	if err := yaml.Unmarshal(raw, p); err != nil {
		return nil, err
	}
	p.LoadProviderKeysFromEnv()
	return p, nil
}

// UncoverKeys returns the keys each engine would use, by engine name.
func UncoverKeys(cfg *ToolConfig) (map[string][]string, error) {
	quietProjectDiscovery()
	p, err := uncoverProvider(cfg)
	if err != nil {
		return nil, err
	}
	raw, err := yaml.Marshal(p)
	if err != nil {
		return nil, err
	}
	keys := map[string][]string{}
	if err := yaml.Unmarshal(raw, &keys); err != nil {
		return nil, err
	}
	maps.DeleteFunc(keys, func(_ string, v []string) bool { return len(v) == 0 })
	return keys, nil
}

// ResolveEngines decides which engines a search asks: the requested ones, else
// `engine` from uncover's config.yaml, else DefaultEngine. "all" means every
// engine with a key. It fails on an unknown engine and on one without a key,
// naming those that have one.
func ResolveEngines(cfg *ToolConfig, requested []string) ([]string, error) {
	keys, err := UncoverKeys(cfg)
	if err != nil {
		return nil, err
	}
	keyed := slices.Sorted(maps.Keys(keys))
	if len(requested) == 0 {
		requested = cfg.flagList("engine", "e")
	}
	if len(requested) == 0 {
		requested = []string{DefaultEngine}
	}
	var out []string
	for _, e := range requested {
		e = strings.ToLower(strings.TrimSpace(e))
		switch {
		case e == "all":
			if len(keyed) == 0 {
				return nil, fmt.Errorf("no search engine has an API key")
			}
			out = append(out, keyed...)
		case !slices.Contains(Engines(), e):
			return nil, fmt.Errorf("unknown engine %q (want %s, or all)", e, strings.Join(Engines(), ", "))
		case e != engineInternetDB && len(keys[e]) == 0:
			have := "none do"
			if len(keyed) > 0 {
				have = "these do: " + strings.Join(keyed, ", ")
			}
			return nil, fmt.Errorf("engine %q has no API key (%s)", e, have)
		default:
			out = append(out, e)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Search runs each query on each engine from ResolveEngines. onHit, when set, is
// called once per distinct exposure, from one goroutine at a time. An engine
// that fails is reported in Errors.
func Search(ctx context.Context, cfg *ToolConfig, engines, queries []string, o SearchOptions, onHit func(Exposure)) (*SearchResult, error) {
	quietProjectDiscovery()
	if o.Limit <= 0 {
		o.Limit = cfg.flagInt("limit", "l")
	}
	if o.Limit <= 0 {
		o.Limit = 100
	}
	if o.Timeout <= 0 {
		o.Timeout = time.Duration(cfg.flagInt("timeout")) * time.Second
	}
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	if o.Proxy == "" {
		o.Proxy = cfg.flagString("proxy")
	}

	provider, err := uncoverProvider(cfg)
	if err != nil {
		return nil, err
	}
	keys, err := UncoverKeys(cfg)
	if err != nil {
		return nil, err
	}
	svc, err := uncover.New(&uncover.Options{
		Agents:   engines,
		Limit:    o.Limit,
		MaxRetry: 1,
		Timeout:  int(o.Timeout.Seconds()),
		Proxy:    o.Proxy,
	})
	if err != nil {
		return nil, err
	}
	// New read only the tool's default file. The session points at svc.Keys, so
	// assigning here is what its requests use.
	svc.Provider = provider
	svc.Keys = provider.GetKeys()

	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		seen   = map[Exposure]bool{}
		redact = newRedactor(keys)
		res    = &SearchResult{Exposures: []Exposure{}, Engines: engines, Errors: []SourceError{}}
	)
	fail := func(engine string, err error) {
		mu.Lock()
		defer mu.Unlock()
		e := SourceError{Source: engine, Error: redact.text(err.Error())}
		if !slices.Contains(res.Errors, e) {
			res.Errors = append(res.Errors, e)
		}
	}
	// The agents are asked directly rather than through svc.Execute, which only
	// logs an engine's failure.
	for _, agent := range svc.Agents {
		wg.Go(func() {
			for _, q := range queries {
				if ctx.Err() != nil {
					return
				}
				ch, err := agent.Query(ctx, svc.Session, &sources.Query{Query: q, Limit: o.Limit})
				if err != nil {
					fail(agent.Name(), err)
					continue
				}
				count := 0
				for r := range ch {
					if r.Error != nil {
						fail(agent.Name(), r.Error)
						continue
					}
					e := Exposure{IP: r.IP, Port: r.Port, Host: r.Host, URL: r.Url, Source: agent.Name(), Query: q}
					// Engines return whole pages, so the limit is enforced here;
					// the channel is still drained to let the agent finish.
					if e.Value() == "" || count >= o.Limit {
						continue
					}
					mu.Lock()
					if !seen[e] {
						seen[e] = true
						count++
						res.Exposures = append(res.Exposures, e)
						if onHit != nil {
							onHit(e)
						}
					}
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	slices.SortFunc(res.Exposures, func(a, b Exposure) int {
		if c := strings.Compare(a.Value(), b.Value()); c != 0 {
			return c
		}
		return strings.Compare(a.Source+a.Query, b.Source+b.Query)
	})
	slices.SortFunc(res.Errors, func(a, b SourceError) int { return strings.Compare(a.Source, b.Source) })
	return res, nil
}

// quietProjectDiscovery silences the libraries' shared logger. Failures reach
// the caller through the results instead, with keys removed.
var quietProjectDiscovery = sync.OnceFunc(func() {
	gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
})
