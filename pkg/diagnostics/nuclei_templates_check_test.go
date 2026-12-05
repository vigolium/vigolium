package diagnostics

import (
	"strings"
	"testing"
	"time"

	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/nucleitemplates"
)

// The templates version and staleness are read off the templates directory,
// not the agent sessions directory, which never carries a marker.
func TestNucleiTemplatesCheckReportsVersionAndStaleness(t *testing.T) {
	dir := t.TempDir()
	if err := nucleitemplates.WriteMarker(dir, nucleitemplates.Marker{
		Version:     "v10.1.0",
		InstalledAt: time.Now().Add(-60 * 24 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	settings := &config.Settings{}
	settings.KnownIssueScan.TemplatesDir = dir

	res := checkNucleiTemplates(settings)
	if res.Status != StatusOK || !strings.Contains(res.Message, "version=v10.1.0") {
		t.Fatalf("templates check = %+v, want OK with version=v10.1.0", res)
	}
	if !strings.Contains(res.Tip, "days old") {
		t.Fatalf("templates tip = %q, want a staleness tip", res.Tip)
	}

	settings.KnownIssueScan.TemplatesVersion = "v10.2.0"
	if res := checkNucleiTemplates(settings); !strings.Contains(res.Tip, "pins v10.2.0") {
		t.Fatalf("templates tip = %q, want the pin mismatch", res.Tip)
	}

	settings.Agent.SessionsDir = dir
	if res := checkSessionsDir(settings); strings.Contains(res.Message, "version=") || res.Tip != "" {
		t.Fatalf("sessions check = %+v, must not report templates facts", res)
	}
}
