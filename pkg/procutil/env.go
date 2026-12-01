package procutil

import (
	"runtime"
	"strings"
)

// EnvWith returns a new environment slice: base with every entry whose name is
// set by one of entries removed, followed by entries. Each name therefore
// appears once, with the value from entries. base is not modified, so passing
// os.Environ() leaves the parent's environment untouched. Names compare
// case-insensitively on Windows, where the environment does.
//
// Use it to hand a child process a secret through its environment rather than
// its argument list, which every local user can read.
func EnvWith(base []string, entries ...string) []string {
	if len(entries) == 0 {
		return append([]string(nil), base...)
	}
	names := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		names[envKey(e)] = struct{}{}
	}
	out := make([]string, 0, len(base)+len(entries))
	for _, e := range base {
		if _, replaced := names[envKey(e)]; replaced {
			continue
		}
		out = append(out, e)
	}
	return append(out, entries...)
}

// envKey is the comparable name of a KEY=VALUE entry.
func envKey(entry string) string {
	name, _, _ := strings.Cut(entry, "=")
	if runtime.GOOS == "windows" {
		return strings.ToUpper(name)
	}
	return name
}
