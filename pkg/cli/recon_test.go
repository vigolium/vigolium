package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vigolium/vigolium/pkg/harvester"
	"github.com/vigolium/vigolium/pkg/osint"
)

func TestReconOutcome(t *testing.T) {
	two := []string{"a", "b"}
	fail := func(names ...string) (out []osint.SourceError) {
		for _, n := range names {
			out = append(out, osint.SourceError{Source: n, Error: "x"})
		}
		return out
	}
	for name, tc := range map[string]struct {
		n    int
		errs []osint.SourceError
		want int
	}{
		"results despite a failure": {1, fail("a"), 0},
		"every source found none":   {0, nil, 0},
		"none, one failed":          {0, fail("a", "a"), ExitIncomplete},
		"nobody answered":           {0, fail("a", "b"), ExitError},
	} {
		err := reconOutcome(tc.n, reconExtras{Sources: two, SourceErrors: tc.errs})
		if tc.want == 0 {
			assert.NoError(t, err, name)
			continue
		}
		require.Error(t, err, name)
		assert.Equal(t, tc.want, classifyExitCode(err), name)
	}
}

// recon keys names the providers it found and never prints a key, in any form.
func TestReconKeysNeverPrintsAKey(t *testing.T) {
	e := newB5Env(t)
	const secret = "k3y-must-not-be-printed"
	dir := filepath.Join(e.home, ".config", "subfinder")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "provider-config.yaml"), []byte("virustotal: ["+secret+"]\n"), 0o600))

	for _, format := range [][]string{{"-j"}, {"--format", "tsv"}, nil} {
		code, out, errOut := e.run(t, nil, append([]string{"recon", "keys"}, format...)...)
		require.Equal(t, 0, code, "%s\n%s", out, errOut)
		assert.Contains(t, out, "virustotal")
		assert.NotContains(t, out+errOut, secret)
	}
	_, out, errOut := e.run(t, nil, "recon", "keys", "-j")
	doc := oneDoc(t, out, errOut)
	validateRegisteredMap(t, doc)
	row := doc["items"].([]any)[0].(map[string]any)
	assert.EqualValues(t, 1, row["keys"])
	assert.Equal(t, filepath.Join(dir, "provider-config.yaml"), row["from"])
}

func TestReconUsageErrors(t *testing.T) {
	e := newB5Env(t)
	for _, args := range [][]string{
		{"recon", "subs", "example.test", "--sources", "nope"},
		{"recon", "urls", "example.test", "--from", "2024-01"},
		{"recon", "urls", "example.test", "--sources", "alienvault", "--match-status", "200"},
		{"recon", "search", "x", "-e", "nope"},
		{"recon", "urls", "example.test", "--sources", "nope"},
		{"recon", "ports", "not-an-address"},
		{"recon", "asn", "AS1", "--sources", "nope"},
		{"recon", "related", "Example Inc", "--sources", "builtwith"},
		{"recon", "code", "x", "--max-pages", "0"},
		{"recon", "cdn", "10.0.0.0/8"},
		{"recon", "cdn", "1.1.1.1", "--only-cdn", "--exclude-cdn"},
	} {
		code, out, errOut := e.run(t, nil, append(args, "-j")...)
		assert.Equal(t, 2, code, "%v\n%s\n%s", args, out, errOut)
	}
	// No proxy port listens there, so the one source asked cannot answer.
	code, out, errOut := e.run(t, nil, "recon", "ports", "192.0.2.1", "--proxy", "http://127.0.0.1:1", "-j")
	assert.Equal(t, ExitError, code, "%s\n%s", out, errOut)
	doc := oneDoc(t, out, errOut)
	validateRegisteredMap(t, doc)
	assert.Len(t, doc["source_errors"], 1)
}

// An address is classified offline; a URL or port around it does not matter.
func TestReconCDN(t *testing.T) {
	e := newB5Env(t)
	code, out, errOut := e.run(t, nil, "recon", "cdn", "104.16.0.1:443", "https://192.0.2.1/x")
	require.Equal(t, 0, code, "%s\n%s", out, errOut)
	assert.Contains(t, out, "\tcloudflare\t104.16.0.1\n")
	assert.Contains(t, out, "192.0.2.1\tnone\t\t192.0.2.1\n")
	_, out, _ = e.run(t, nil, "recon", "cdn", "104.16.0.1", "192.0.2.1", "--exclude-cdn")
	assert.Equal(t, "192.0.2.1\n", out)
	_, out, errOut = e.run(t, nil, "recon", "cdn", "104.16.0.1", "-j")
	validateRegisteredMap(t, oneDoc(t, out, errOut))
}

// The source listing covers every recon lookup, so a new command or source shows
// up in it, and says which sources lack a key without printing one.
func TestReconListsEverySource(t *testing.T) {
	e := newB5Env(t)
	const secret = "k3y-must-not-be-printed"
	dir := filepath.Join(e.home, ".config", "subfinder")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "provider-config.yaml"), []byte("virustotal: ["+secret+"]\n"), 0o600))

	for _, args := range [][]string{{"recon"}, {"man", "recon"}} {
		code, out, errOut := e.run(t, nil, args...)
		require.Equal(t, 0, code, "%s\n%s", out, errOut)
		assert.NotContains(t, out+errOut, secret)
		for _, name := range append(osint.SubdomainSources(), harvester.SourceNames()...) {
			assert.Contains(t, out, name)
		}
	}

	_, out, errOut := e.run(t, nil, "man", "recon", "-j")
	doc := oneDoc(t, out, errOut)
	validateRegisteredMap(t, doc)
	states := map[string]map[string]any{}
	for _, g := range doc["items"].([]any)[0].(map[string]any)["sources"].([]any) {
		group := g.(map[string]any)
		states[group["command"].(string)] = map[string]any{}
		for _, s := range group["sources"].([]any) {
			src := s.(map[string]any)
			states[group["command"].(string)][src["name"].(string)] = src["state"]
		}
	}
	for _, sub := range subcommandNames(reconCmd) {
		if sub != "keys" {
			assert.NotEmpty(t, states["recon "+sub], sub)
		}
	}
	assert.Equal(t, "key_found", states["recon urls"]["virustotal"])
	assert.Equal(t, "key_found", states["recon subs"]["virustotal"])
	assert.Equal(t, "needs_key", states["recon urls"]["intelx"])
	assert.Equal(t, "free", states["recon subs"]["crtsh"])

	// Under -j help is not a document, so the bare group stays a usage error.
	code, _, _ := e.run(t, nil, "recon", "-j")
	assert.Equal(t, 2, code)
}
