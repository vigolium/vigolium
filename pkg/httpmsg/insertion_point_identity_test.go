package httpmsg

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

func pointIDs(ips []InsertionPoint, t InsertionPointType) []string {
	var out []string
	for _, ip := range ips {
		if ip.Type() == t {
			out = append(out, PointID(ip))
		}
	}
	return out
}

func mustPoints(t *testing.T, raw string) []InsertionPoint {
	t.Helper()
	ips, err := CreateAllInsertionPoints([]byte(raw), false)
	if err != nil {
		t.Fatal(err)
	}
	return ips
}

func TestPointID_DuplicateQueryKeys(t *testing.T) {
	ips := mustPoints(t, "GET /x?id=1&id=2&q=3 HTTP/1.1\r\nHost: a.test\r\n\r\n")
	if got := strings.Join(pointIDs(ips, INS_PARAM_URL), ","); got != "URL_PARAM:id,URL_PARAM:id#2,URL_PARAM:q" {
		t.Fatalf("ids = %s", got)
	}

	second := FindInsertionPoint(ips, "URL_PARAM", "id#2")
	if second == nil || second.BaseValue() != "2" || second.Name() != "id" {
		t.Fatalf("id#2 = %v", second)
	}
	if first := FindInsertionPoint(ips, "url_param", "id"); first == nil || first.BaseValue() != "1" {
		t.Fatalf("id = %v", first)
	}
	if FindInsertionPointByID(ips, "URL_PARAM:id#2") != second {
		t.Fatal("FindInsertionPointByID did not return the second id")
	}
	if FindInsertionPointByID(ips, "URL_PARAM:id#3") != nil {
		t.Fatal("a third id does not exist")
	}

	// The payload lands in the second occurrence only.
	got := string(second.BuildRequest([]byte("X")))
	if !strings.HasPrefix(got, "GET /x?id=1&id=X&q=3 ") {
		t.Fatalf("built %q", got)
	}
}

func TestPointID_SameNameInQueryAndBody(t *testing.T) {
	ips := mustPoints(t, "POST /x?id=1 HTTP/1.1\r\nHost: a.test\r\n"+
		"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 4\r\n\r\nid=2")
	q, b := FindInsertionPoint(ips, "URL_PARAM", "id"), FindInsertionPoint(ips, "BODY_PARAM", "id")
	if q == nil || b == nil || q == b {
		t.Fatalf("query %v body %v", q, b)
	}
	if PointID(q) != "URL_PARAM:id" || PointID(b) != "BODY_PARAM:id" {
		t.Fatalf("ids %s %s", PointID(q), PointID(b))
	}

	// A typeless plain name two points carry is refused, naming both.
	ip, err := ResolveInsertionPoint(ips, "", "id")
	var amb *AmbiguousPointError
	if ip != nil || !errors.As(err, &amb) {
		t.Fatalf("want ambiguity, got %v %v", ip, err)
	}
	if strings.Join(amb.Candidates, ",") != "URL_PARAM:id,BODY_PARAM:id" {
		t.Fatalf("candidates %v", amb.Candidates)
	}
	if FindInsertionPoint(ips, "", "id") != nil {
		t.Fatal("FindInsertionPoint must not pick one of an ambiguous pair")
	}
}

func TestPointID_JSONKeyAtTwoDepths(t *testing.T) {
	body := `{"id":1,"user":{"id":2},"a":{"b":{"id":3}}}`
	ips := mustPoints(t, "POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/json\r\n"+
		"Content-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
	if got := strings.Join(pointIDs(ips, INS_PARAM_JSON), ","); got != "JSON_PARAM:id,JSON_PARAM:user.id,JSON_PARAM:a.b.id" {
		t.Fatalf("ids = %s", got)
	}
	deep := FindInsertionPoint(ips, "JSON_PARAM", "a.b.id")
	if deep == nil || deep.BaseValue() != "3" || deep.Name() != "id" {
		t.Fatalf("a.b.id = %v", deep)
	}
	// The identity of the top-level key is its plain name.
	if top := FindInsertionPoint(ips, "JSON_PARAM", "id"); top == nil || top.BaseValue() != "1" {
		t.Fatalf("id = %v", top)
	}

	// Without a top-level key the plain name is ambiguous.
	body = `{"a":{"id":1},"b":{"id":2}}`
	ips = mustPoints(t, "POST /x HTTP/1.1\r\nHost: a.test\r\nContent-Type: application/json\r\n"+
		"Content-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"+body)
	if _, err := ResolveInsertionPoint(ips, "JSON_PARAM", "id"); err == nil {
		t.Fatal("two nested ids: the plain name must be ambiguous")
	}
	if ip := FindInsertionPoint(ips, "JSON_PARAM", "b.id"); ip == nil || ip.BaseValue() != "2" {
		t.Fatalf("b.id = %v", ip)
	}
}

// TestPointID_StableAcrossSets: the opt-in and nested points are appended
// after the plain ones, so a plain point's identity is the same in every set
// built from the request.
func TestPointID_StableAcrossSets(t *testing.T) {
	raw := []byte("POST /x?id=1&id=2 HTTP/1.1\r\nHost: a.test\r\nX-Id: 1\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 28\r\n\r\nid=3&data=%7B%22id%22%3A1%7D")
	plain, err := CreateAllInsertionPoints(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	all, err := CreateInsertionPoints(raw, InsertionPointOptions{IncludeNested: true, ParamNames: true, EntireBody: true})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, ip := range all {
		id := PointID(ip)
		if seen[id] {
			t.Fatalf("identity %s is not unique", id)
		}
		seen[id] = true
	}
	for _, ip := range plain {
		if !seen[PointID(ip)] {
			t.Fatalf("%s is missing from the full set", PointID(ip))
		}
		if got := FindInsertionPointByID(all, PointID(ip)); got == nil || got.BaseValue() != ip.BaseValue() || got.Type() != ip.Type() {
			t.Fatalf("%s resolves to %v in the full set", PointID(ip), got)
		}
	}
}

func TestPointID_HeaderCaseInsensitive(t *testing.T) {
	ips := mustPoints(t, "GET / HTTP/1.1\r\nHost: a.test\r\nX-Api-Key: k\r\n\r\n")
	ip := FindInsertionPoint(ips, "HEADER", "x-api-key")
	if ip == nil || ip.BaseValue() != "k" {
		t.Fatalf("header = %v", ip)
	}
	if FindInsertionPointByID(ips, "header:X-API-KEY") != ip {
		t.Fatal("identity lookup must fold the header name and type")
	}
}

func TestPointID_StandalonePoint(t *testing.T) {
	ip := NewParameterInsertionPoint([]byte("GET /?id=1 HTTP/1.1\r\n\r\n"), NewURLParam("id", "1"))
	if got := PointID(ip); got != "URL_PARAM:id" {
		t.Fatalf("PointID = %q", got)
	}
	if PointID(nil) != "" {
		t.Fatal("nil point")
	}
	if PointLocator("URL_PARAM:id#2") != "id#2" || PointLocator("plain") != "plain" {
		t.Fatal("PointLocator")
	}
}

// TestAssignPointIDs_LiteralHashName: a parameter literally named like an
// occurrence does not collide with a numbered one.
func TestAssignPointIDs_LiteralHashName(t *testing.T) {
	ips := mustPoints(t, "GET /x?a%232=0&a=1&a=2 HTTP/1.1\r\nHost: a.test\r\n\r\n")
	seen := map[string]bool{}
	for _, id := range pointIDs(ips, INS_PARAM_URL) {
		if seen[id] {
			t.Fatalf("duplicate identity %s in %v", id, pointIDs(ips, INS_PARAM_URL))
		}
		seen[id] = true
	}
}
