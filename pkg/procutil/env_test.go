package procutil

import (
	"reflect"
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
