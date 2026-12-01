package wsdl

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// A WSDL is target-controlled input: discovery parses the ones it finds in
// target responses. These tests feed the generator the shapes that used to
// recurse without bound or fan out exponentially; before the bounds in xsd.go
// the first two overflowed the Go stack, which no recover catches.

// addResponseElement is calcWSDL's own AddResponse declaration, kept in every
// schema below so the output message still resolves.
const addResponseElement = `
      <s:element name="AddResponse">
        <s:complexType>
          <s:sequence>
            <s:element minOccurs="1" maxOccurs="1" name="AddResult" type="s:int"/>
          </s:sequence>
        </s:complexType>
      </s:element>`

// wsdlWithSchema returns calcWSDL with the contents of its <s:schema> element
// replaced by body.
func wsdlWithSchema(t *testing.T, body string) string {
	t.Helper()
	const openTag = `<s:schema elementFormDefault="qualified" targetNamespace="http://tempuri.org/">`
	const closeTag = `</s:schema>`
	start := strings.Index(calcWSDL, openTag)
	end := strings.Index(calcWSDL, closeTag)
	if start < 0 || end < start {
		t.Fatal("calcWSDL has no <s:schema> element to replace")
	}
	return calcWSDL[:start+len(openTag)] + body + "\n    " + calcWSDL[end:]
}

// assertWellFormedXML fails when body is not a well-formed XML document.
func assertWellFormedXML(t *testing.T, body []byte) {
	t.Helper()
	dec := xml.NewDecoder(strings.NewReader(string(body)))
	for {
		_, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatalf("generated body is not well-formed XML: %v", err)
		}
	}
}

func TestGenerate_CyclicExtensionBaseTerminates(t *testing.T) {
	// A extends B and B extends A: resolving either type's parts used to recurse
	// through the other forever.
	data := wsdlWithSchema(t, `
      <s:element name="Add" type="tns:A"/>
      <s:complexType name="A">
        <s:complexContent>
          <s:extension base="tns:B">
            <s:sequence><s:element name="fromA" type="s:int"/></s:sequence>
          </s:extension>
        </s:complexContent>
      </s:complexType>
      <s:complexType name="B">
        <s:complexContent>
          <s:extension base="tns:A">
            <s:sequence><s:element name="fromB" type="s:int"/></s:sequence>
          </s:extension>
        </s:complexContent>
      </s:complexType>`+addResponseElement)

	reqs := collect(t, data, Options{})
	if len(reqs) != 2 {
		t.Fatalf("expected 2 requests (SOAP 1.1 + 1.2 bindings), got %d", len(reqs))
	}
	for _, rr := range reqs {
		raw := string(rr.Request().Raw())
		// Each type on the cycle contributes its own members exactly once.
		for _, leaf := range []string{"<fromA>0</fromA>", "<fromB>0</fromB>"} {
			if got := strings.Count(raw, leaf); got != 1 {
				t.Errorf("expected %s exactly once, got %d:\n%s", leaf, got, raw)
			}
		}
		assertWellFormedXML(t, rr.Request().Body())
	}
}

func TestGenerate_SelfReferencingElementTerminates(t *testing.T) {
	// A global element that carries both a name and a ref to itself: following
	// the ref used to re-enter the same element without advancing the depth.
	data := wsdlWithSchema(t, `
      <s:element name="Loop" ref="tns:Loop"/>
      <s:element name="Add">
        <s:complexType>
          <s:sequence>
            <s:element ref="tns:Loop"/>
            <s:element minOccurs="1" maxOccurs="1" name="intA" type="s:int"/>
          </s:sequence>
        </s:complexType>
      </s:element>`+addResponseElement)

	reqs := collect(t, data, Options{})
	if len(reqs) != 2 {
		t.Fatalf("expected 2 requests (SOAP 1.1 + 1.2 bindings), got %d", len(reqs))
	}
	for _, rr := range reqs {
		raw := string(rr.Request().Raw())
		// The unresolvable ref degrades to a placeholder leaf and its siblings
		// are still rendered.
		if !strings.Contains(raw, "<Loop></Loop>") {
			t.Errorf("self-referencing element not rendered as a placeholder leaf:\n%s", raw)
		}
		if !strings.Contains(raw, "<intA>0</intA>") {
			t.Errorf("sibling of the self-referencing element missing:\n%s", raw)
		}
		assertWellFormedXML(t, rr.Request().Body())
	}
}

func TestGenerate_FanOutIsBudgeted(t *testing.T) {
	// T has 12 children of its own type. maxGenDepth alone lets that render
	// 12^6 (about three million) elements; maxGenBytes stops it near 1 MiB.
	var children strings.Builder
	for i := range 12 {
		fmt.Fprintf(&children, `<s:element name="c%d" type="tns:T"/>`, i)
	}
	data := wsdlWithSchema(t, `
      <s:element name="Add" type="tns:T"/>
      <s:complexType name="T"><s:sequence>`+children.String()+`</s:sequence></s:complexType>`+addResponseElement)

	reqs := collect(t, data, Options{})
	if len(reqs) != 2 {
		t.Fatalf("expected 2 requests (SOAP 1.1 + 1.2 bindings), got %d", len(reqs))
	}
	for _, rr := range reqs {
		raw := rr.Request().Raw()
		if len(raw) >= 2<<20 {
			t.Errorf("generated request is %d bytes, want under %d", len(raw), 2<<20)
		}
		// The fixture really does exceed the budget: a body that stayed small
		// would mean the cap was never exercised.
		if len(raw) < maxGenBytes {
			t.Errorf("generated request is %d bytes, expected the %d-byte budget to be reached", len(raw), maxGenBytes)
		}
		// Truncation omits later elements; it never cuts a tag in half.
		assertWellFormedXML(t, rr.Request().Body())
	}
}
