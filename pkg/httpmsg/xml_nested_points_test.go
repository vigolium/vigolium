package httpmsg

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func xmlRequest(body string) []byte {
	return []byte("POST / HTTP/1.1\r\nHost: h\r\nContent-Type: application/xml\r\n\r\n" + body)
}

// CDATA content is the element's text: one point over exactly the content,
// even when it contains '>'. Empty CDATA and comments give no point.
func TestParseXMLBody_CDATA(t *testing.T) {
	request := xmlRequest(`<r><c><![CDATA[John]]></c><d><![CDATA[a > b]]></d><k><![CDATA[]]></k><m><!-- note --></m></r>`)
	params, err := ParseXMLBody(request, FindBodyOffset(request))
	if err != nil {
		t.Fatalf("ParseXMLBody: %v", err)
	}
	got := map[string]string{}
	for _, p := range params {
		if p.Type() != ParamXML {
			continue
		}
		got[p.Name()] = p.Value()
		if raw := string(request[p.ValueStart():p.ValueEnd()]); raw != p.Value() {
			t.Errorf("%s: offsets cover %q, value is %q", p.Name(), raw, p.Value())
		}
	}
	want := map[string]string{"c": "John", "d": "a > b"}
	if len(got) != len(want) {
		t.Fatalf("XML text params = %v, want %v", got, want)
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s = %q, want %q", name, got[name], value)
		}
	}

	points, err := CreateAllInsertionPoints(request, false)
	if err != nil {
		t.Fatalf("CreateAllInsertionPoints: %v", err)
	}
	for _, ip := range points {
		if ip.Type() == INS_PARAM_XML && ip.Name() == "d" {
			built := ip.BuildRequest([]byte("PAY"))
			if !bytes.Contains(built, []byte(`<d><![CDATA[PAY]]></d>`)) {
				t.Errorf("payload did not replace the CDATA content: %q", built)
			}
			return
		}
	}
	t.Fatal("no XML insertion point named d")
}

// An attribute's base value is the bytes the request carries, case included.
func TestParseXMLBody_AttributeValueKeepsCase(t *testing.T) {
	request := xmlRequest(`<u Role="Admin" token='AbC123'>x</u>`)
	params, err := ParseXMLBody(request, FindBodyOffset(request))
	if err != nil {
		t.Fatalf("ParseXMLBody: %v", err)
	}
	want := map[string]string{"u@role": "Admin", "u@token": "AbC123"}
	seen := 0
	for _, p := range params {
		if p.Type() != ParamXMLAttr {
			continue
		}
		seen++
		if p.Value() != want[p.Name()] {
			t.Errorf("%s = %q, want %q", p.Name(), p.Value(), want[p.Name()])
		}
		if raw := string(request[p.ValueStart():p.ValueEnd()]); raw != p.Value() {
			t.Errorf("%s: offsets cover %q, value is %q", p.Name(), raw, p.Value())
		}
	}
	if seen != len(want) {
		t.Fatalf("saw %d attribute params, want %d", seen, len(want))
	}
}

func nestedPoints(t *testing.T, request string) map[string]*NestedInsertionPoint {
	t.Helper()
	points, err := CreateAllInsertionPoints([]byte(request), true)
	if err != nil {
		t.Fatalf("CreateAllInsertionPoints: %v", err)
	}
	out := map[string]*NestedInsertionPoint{}
	for _, ip := range points {
		if nip, ok := ip.(*NestedInsertionPoint); ok {
			out[nip.Name()] = nip
		}
	}
	return out
}

// A nested JSON value that was not a string takes a payload bare only when the
// payload is itself a JSON number or literal; otherwise it is quoted, so the
// nested document stays valid JSON. String values keep their escaping.
func TestNestedJSONChildQuotesNonStringValues(t *testing.T) {
	// data = {"id":5,"n":"x","ok":true,"z":null}
	nested := nestedPoints(t, "GET /a?data=%7B%22id%22%3A5%2C%22n%22%3A%22x%22%2C%22ok%22%3Atrue%2C%22z%22%3Anull%7D HTTP/1.1\r\nHost: h\r\n\r\n")
	tests := []struct{ point, payload, want string }{
		{"id", "abc", `{"id":"abc","n":"x","ok":true,"z":null}`},
		{"id", "7", `{"id":7,"n":"x","ok":true,"z":null}`},
		{"id", "1-1", `{"id":"1-1","n":"x","ok":true,"z":null}`},
		{"id", `a"b`, `{"id":"a\"b","n":"x","ok":true,"z":null}`},
		{"ok", "abc", `{"id":5,"n":"x","ok":"abc","z":null}`},
		{"ok", "false", `{"id":5,"n":"x","ok":false,"z":null}`},
		{"z", "abc", `{"id":5,"n":"x","ok":true,"z":"abc"}`},
		{"n", "abc", `{"id":5,"n":"abc","ok":true,"z":null}`},
		{"n", "7", `{"id":5,"n":"7","ok":true,"z":null}`},
	}
	for _, tt := range tests {
		t.Run(tt.point+"="+tt.payload, func(t *testing.T) {
			nip := nested[tt.point]
			if nip == nil {
				t.Fatalf("no nested point %q (have %d)", tt.point, len(nested))
			}
			child := nip.getChildEncodedValue([]byte(tt.payload))
			if string(child) != tt.want {
				t.Fatalf("child document = %s, want %s", child, tt.want)
			}
			if !json.Valid(child) {
				t.Fatalf("child document is not valid JSON: %s", child)
			}
		})
	}
}

// Injecting into one member of a nested URL-encoded value leaves its siblings
// byte for byte, including an inner %26 and %2B.
func TestNestedURLEncodedKeepsSiblings(t *testing.T) {
	// outer = a=1&b=x%26y&c=1%2B2   (b is "x&y", c is "1+2")
	const request = "GET /a?outer=a%3D1%26b%3Dx%2526y%26c%3D1%252B2 HTTP/1.1\r\nHost: h\r\n\r\n"
	nested := nestedPoints(t, request)
	for name, wantBase := range map[string]string{"a": "1", "b": "x&y", "c": "1+2"} {
		nip := nested[name]
		if nip == nil {
			t.Fatalf("no nested point %q (have %d)", name, len(nested))
		}
		if nip.BaseValue() != wantBase {
			t.Errorf("%s base value = %q, want %q", name, nip.BaseValue(), wantBase)
		}
	}
	if len(nested) != 3 {
		t.Errorf("nested points = %d, want 3 (a, b, c)", len(nested))
	}
	built := string(nested["a"].BuildRequest([]byte("P")))
	want := strings.Replace(request, "a%3D1", "a%3DP", 1)
	if built != want {
		t.Fatalf("injecting into a changed its siblings:\n got %q\nwant %q", built, want)
	}

	// A value that is still percent-encoded as a whole keeps that layer.
	const double = "GET /a?outer=a%253D1%2526b%253D2 HTTP/1.1\r\nHost: h\r\n\r\n"
	dn := nestedPoints(t, double)
	if dn["a"] == nil {
		t.Fatalf("no nested point a in the double-encoded request (have %d)", len(dn))
	}
	built = string(dn["a"].BuildRequest([]byte("P")))
	want = strings.Replace(double, "a%253D1", "a%253DP", 1)
	if built != want {
		t.Fatalf("double-encoded value lost a layer:\n got %q\nwant %q", built, want)
	}
}
