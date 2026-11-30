package diagnostics

import (
	"testing"

	"github.com/vigolium/vigolium/pkg/audit/bin"
)

// The vigolium-audit fix item exists for downloading (default) builds; an embedded build's failing helper is not fixable by
// re-running the extraction, so --fix must not claim it.
func TestAuditHelperFixableOnlyWhenExternal(t *testing.T) {
	r := &Report{EmbeddedBinaries: map[string]*CheckResult{
		"vigolium-audit": {Status: StatusWarning},
	}}
	var item *fixableItem
	for _, it := range fixRegistry() {
		if it.Key == "vigolium-audit" {
			it := it
			item = &it
		}
	}
	if item == nil {
		t.Fatal("no vigolium-audit fix item")
	}
	if got, want := item.IsFailing(r), bin.External(); got != want {
		t.Errorf("IsFailing = %v, want %v (External=%v)", got, want, bin.External())
	}
	r.EmbeddedBinaries["vigolium-audit"].Status = StatusOK
	if item.IsFailing(r) {
		t.Error("IsFailing true for a healthy helper")
	}
}

// checkAuditBinary never downloads: a plain doctor run on a downloading build
// reports the helper state, and an audit_embed build reports its source.
func TestCheckAuditBinaryReportsSource(t *testing.T) {
	t.Setenv(bin.CacheDirEnv, t.TempDir())
	t.Setenv(bin.RegistryEnv, "http://plain-http.invalid")
	c := checkAuditBinary()
	want := "source: " + bin.SourceEmbedded
	if bin.External() {
		want = "source: " + bin.SourceDownload
	}
	found := false
	for _, d := range c.Details {
		if d == want {
			found = true
		}
	}
	if !found {
		t.Errorf("details %v lack %q", c.Details, want)
	}
	if bin.External() && c.Status == StatusOK {
		t.Error("a downloading build with an unusable registry reported the helper OK")
	}
}

// A downloading build that has not fetched the helper yet checks OK, so a
// bare `doctor --fix` (and `init`) never downloads it; only
// `--fix --only vigolium-audit` does.
func TestAuditHelperNotDownloadedIsNotFixable(t *testing.T) {
	if !bin.External() {
		t.Skip("audit_embed build: nothing to download")
	}
	t.Setenv(bin.CacheDirEnv, t.TempDir())
	t.Setenv(bin.RegistryEnv, "")
	t.Setenv(bin.BinaryEnv, "")
	c := checkAuditBinary()
	if bin.Status().Err != nil {
		t.Skipf("this build pins no helper: %v", bin.Status().Err)
	}
	if c.Status != StatusOK {
		t.Fatalf("status = %v (%s), want OK for a not-yet-downloaded helper", c.Status, c.Message)
	}
	r := &Report{EmbeddedBinaries: map[string]*CheckResult{"vigolium-audit": c}}
	for _, it := range fixRegistry() {
		if it.Key == "vigolium-audit" && it.IsFailing(r) {
			t.Error("a not-yet-downloaded helper is fixable by a bare --fix")
		}
	}
}
