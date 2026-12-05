package procutil

import (
	"context"
	"os"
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

// ctxEnvKey carries per-run environment entries through a context.
type ctxEnvKey struct{}

// WithEnv returns a context carrying entries (KEY=VALUE) for every child
// process started under it with CommandEnv, on top of any entries ctx already
// carries; a later entry for the same name wins. It is how one run hands its
// subprocesses settings that must not leak to a concurrent run in the same
// process (server mode), which the process environment cannot do.
func WithEnv(ctx context.Context, entries ...string) context.Context {
	if len(entries) == 0 {
		return ctx
	}
	merged := EnvWith(ContextEnv(ctx), entries...)
	return context.WithValue(ctx, ctxEnvKey{}, merged)
}

// ContextEnv returns the entries ctx carries, or nil. The slice is a copy.
func ContextEnv(ctx context.Context) []string {
	entries, _ := ctx.Value(ctxEnvKey{}).([]string)
	return append([]string(nil), entries...)
}

// CommandEnv returns the environment for a child process started under ctx:
// base (the process environment when base is nil) with the entries ctx carries
// applied. When ctx carries none, base is returned unchanged - nil still means
// "inherit" to exec.Cmd.
func CommandEnv(ctx context.Context, base []string) []string {
	extra := ContextEnv(ctx)
	if len(extra) == 0 {
		return base
	}
	if base == nil {
		base = os.Environ()
	}
	return EnvWith(base, extra...)
}
