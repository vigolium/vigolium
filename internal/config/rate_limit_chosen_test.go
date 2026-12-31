package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vigolium/vigolium/public"
)

// Only the built-in default may apply per server. A layer that writes
// rate_limit chose the rate, the default's own number included.
func TestRateLimitChosen(t *testing.T) {
	load := func(t *testing.T, yaml string) *Settings {
		t.Helper()
		path := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		s, err := LoadSettings(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	const other = "scanning_pace:\n  concurrency: 7\n"
	for name, tc := range map[string]struct {
		file, profile string
		set           bool
		wantRate      int
		wantChosen    bool
	}{
		"nothing":                 {wantRate: 100},
		"file without the key":    {file: other, wantRate: 100},
		"file, null":              {file: "scanning_pace:\n  rate_limit:\n", wantRate: 100},
		"file, default's number":  {file: "scanning_pace:\n  rate_limit: 100\n", wantRate: 100, wantChosen: true},
		"file, zero":              {file: "scanning_pace:\n  rate_limit: 0\n", wantChosen: true},
		"profile without the key": {profile: other, wantRate: 100},
		"profile":                 {profile: "scanning_pace:\n  rate_limit: 30\n", wantRate: 30, wantChosen: true},
		"file, then profile without the key": {file: "scanning_pace:\n  rate_limit: 30\n", profile: other,
			wantRate: 30, wantChosen: true},
		"--set":              {set: true, wantRate: 100, wantChosen: true},
		"the shipped config": {file: string(public.DefaultConfigYAML), wantRate: 100},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.set {
				SetProcessOverlay([]OverlayEntry{{Key: "scanning_pace.rate_limit", Value: "100"}, {Key: "scanning_pace.concurrency", Value: "3"}})
				defer SetProcessOverlay(nil)
			}
			s := load(t, tc.file)
			if tc.profile != "" {
				if err := ApplyProfileData(s, []byte(tc.profile), "test"); err != nil {
					t.Fatal(err)
				}
			}
			s = CloneSettings(s)
			if s.ScanningPace.RateLimit != tc.wantRate || s.ScanningPace.RateLimitChosen != tc.wantChosen {
				t.Errorf("rate %d chosen %v, want %d %v",
					s.ScanningPace.RateLimit, s.ScanningPace.RateLimitChosen, tc.wantRate, tc.wantChosen)
			}
		})
	}
}
