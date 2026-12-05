package procutil

import (
	"context"
	"reflect"
	"slices"
	"testing"
)

func TestEnvWith(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"ANTHROPIC_API_KEY=FAKE-INHERITED-0001",
		"ANTHROPIC_API_KEY_FILE=/tmp/keep",
		"HOME=/home/u",
		"ANTHROPIC_API_KEY=FAKE-INHERITED-0002",
	}
	snapshot := append([]string(nil), base...)

	got := EnvWith(base, "ANTHROPIC_API_KEY=FAKE-API-KEY-0001")
	want := []string{
		"PATH=/usr/bin",
		"ANTHROPIC_API_KEY_FILE=/tmp/keep",
		"HOME=/home/u",
		"ANTHROPIC_API_KEY=FAKE-API-KEY-0001",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("EnvWith = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(base, snapshot) {
		t.Errorf("EnvWith modified its base: %v, want %v", base, snapshot)
	}

	// No entries: an independent copy of base.
	cp := EnvWith(base)
	if !reflect.DeepEqual(cp, base) {
		t.Errorf("EnvWith(base) = %v, want %v", cp, base)
	}
	cp[0] = "PATH=/changed"
	if base[0] != "PATH=/usr/bin" {
		t.Error("EnvWith(base) shares its backing array with base")
	}
}

func TestContextEnv(t *testing.T) {
	ctx := context.Background()
	if got := CommandEnv(ctx, nil); got != nil {
		t.Fatalf("CommandEnv with no ctx entries = %v, want nil (inherit)", got)
	}
	base := []string{"PATH=/usr/bin"}
	if got := CommandEnv(ctx, base); !reflect.DeepEqual(got, base) {
		t.Fatalf("CommandEnv changed base without ctx entries: %v", got)
	}

	ctx = WithEnv(ctx, "A=1", "B=1")
	ctx = WithEnv(ctx, "B=2")
	if got, want := ContextEnv(ctx), []string{"A=1", "B=2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ContextEnv = %v, want %v", got, want)
	}
	got := CommandEnv(ctx, []string{"PATH=/usr/bin", "A=0"})
	if want := []string{"PATH=/usr/bin", "A=1", "B=2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("CommandEnv = %v, want %v", got, want)
	}

	t.Setenv("VIGOLIUM_CTXENV_PROBE", "inherited")
	if !slices.Contains(CommandEnv(ctx, nil), "VIGOLIUM_CTXENV_PROBE=inherited") {
		t.Error("CommandEnv(ctx, nil) dropped the process environment")
	}
}
