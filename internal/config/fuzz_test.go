package config

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzSetFieldEdit(f *testing.F) {
	for _, s := range [][2]string{
		{"scanning_pace.concurrency", "5"},
		{"scope.host.include.add", "a, {b: c}"},
		{"scope.host.include.remove", "[a"},
		{"scope.host.include.clear", ""},
		{".", "~"}, {"add", "x"}, {"", ""}, {".add", "x"}, {"a..b", "{"},
		{"dynamic_assessment.extensions.variables.k\u023a", "- !!binary x\n&a [*a]"},
		{"notify", "{a: 1}"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, key, value string) {
		if len(key)+len(value) > 4096 {
			return
		}
		s := DefaultSettings()
		_, _ = SetFieldEdit(s, key, value)
		_, _ = SettingValue(s, key)
		_, _ = SettingDisplay(s, key)
		_ = IsSensitiveSetting(s, key, value)
	})
}

func FuzzLoadSettings(f *testing.F) {
	for _, s := range []string{
		"", "a: [", "scope: null", "scope: {host: {include: 5}}",
		"dynamic_assessment: {extensions: {variables: {a: ~}}}\n---\nx: 1",
		"scanning_pace: &a {concurrency: -1, x: *a}", "? {a: b}\n: c",
	} {
		f.Add([]byte(s))
	}
	path := filepath.Join(f.TempDir(), "c.yaml")
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := LoadSettings(path); err == nil && s == nil {
			t.Fatal("no settings and no error")
		}
	})
}
