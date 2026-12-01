package xss_dom_confirm

import (
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/spitolas"
)

func TestMatchCanary(t *testing.T) {
	canary := "vigolium-x-abcdef"
	dialogs := []spitolas.DialogEvent{
		{Type: "alert", Message: "unrelated"},
		{Type: "confirm", Message: "wrapping " + canary + " inside"},
	}
	hit := matchCanary(dialogs, canary)
	if hit == nil {
		t.Fatalf("expected canary match")
	}
	if hit.Type != "confirm" {
		t.Fatalf("matched wrong dialog: %+v", hit)
	}

	if matchCanary(dialogs, "vigolium-x-not-here") != nil {
		t.Fatalf("expected no match for absent canary")
	}
}

func TestNavigableURLAppendsHashFragment(t *testing.T) {
	rr, err := httpmsg.GetRawRequestFromURL("http://example.com/search?q=hello")
	if err != nil {
		t.Fatalf("GetRawRequestFromURL: %v", err)
	}
	points, err := httpmsg.CreateAllInsertionPoints(rr.Request().Raw(), true)
	if err != nil {
		t.Fatalf("CreateAllInsertionPoints: %v", err)
	}

	var qPoint httpmsg.InsertionPoint
	for _, ip := range points {
		if ip.Type() == httpmsg.INS_PARAM_URL && ip.Name() == "q" {
			qPoint = ip
			break
		}
	}
	if qPoint == nil {
		t.Fatalf("q insertion point not found; got %d points", len(points))
	}

	fuzzedRaw := qPoint.BuildRequest([]byte(`"'><svg/onload=alert("vigolium-x-test")>//`))
	fuzzedReq, err := httpmsg.ParseRawRequest(string(fuzzedRaw))
	if err != nil {
		t.Fatalf("ParseRawRequest: %v", err)
	}
	fuzzedReq = fuzzedReq.WithService(rr.Service())

	url, err := navigableURL(fuzzedReq, `<svg/onload=alert("vigolium-x-test")>`)
	if err != nil {
		t.Fatalf("navigableURL: %v", err)
	}

	if !strings.Contains(url, "q=") {
		t.Fatalf("URL missing q param: %q", url)
	}
	if !strings.Contains(url, "#") {
		t.Fatalf("URL missing hash fragment: %q", url)
	}
}

// TestFreshGivesEachScanItsOwnBudget pins the pairing the browser budget relies
// on: its total is monotonic, so the module must be a new instance per scan.
func TestFreshGivesEachScanItsOwnBudget(t *testing.T) {
	m := New()
	fresh, ok := m.Fresh().(*Module)
	if !ok {
		t.Fatalf("Fresh() returned %T, want *Module", m.Fresh())
	}
	if fresh == m {
		t.Fatal("Fresh() returned the same instance")
	}
	if fresh.budget == nil || fresh.budget == m.budget {
		t.Fatal("Fresh() must come with its own browser budget")
	}
}
