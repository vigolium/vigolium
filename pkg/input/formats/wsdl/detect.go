package wsdl

import (
	"bytes"
)

// IsWSDL reports whether data looks like a SOAP WSDL 1.1 document: a
// <definitions> root together with the WSDL namespace AND a SOAP binding
// namespace. Requiring all three keeps arbitrary XML (SVG, RSS, sitemaps, SAML,
// plain XSD) from being misclassified, and excludes WSDLs that only declare a
// non-SOAP <http:binding> — which this parser can't turn into SOAP traffic.
func IsWSDL(data []byte) bool {
	return bytes.Contains(data, []byte("definitions")) &&
		bytes.Contains(data, []byte("schemas.xmlsoap.org/wsdl/")) &&
		bytes.Contains(data, []byte("schemas.xmlsoap.org/wsdl/soap"))
}
