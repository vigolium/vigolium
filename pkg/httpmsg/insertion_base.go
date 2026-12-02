package httpmsg

import (
	"bytes"
	"io"
	"net/http/httputil"
	"strconv"
	"strings"

	"github.com/vigolium/vigolium/pkg/contentcoding"
)

// The base request insertion points are built against.
//
// A captured request can carry its body chunked (Transfer-Encoding: chunked)
// or compressed (Content-Encoding: gzip, deflate, br, zstd). Parsed as it
// stands, the body parsers read chunk-size lines and compressed bytes as if
// they were the form, JSON or XML document, so the points land inside the
// framing and every payload corrupts the body. Points are therefore built
// against a normalized copy: the body decoded, Transfer-Encoding and
// Content-Encoding removed, Content-Length set to the decoded length. Every
// request a point builds is that normalized message with the payload in it.
//
// Only the point factory normalizes. The stored record, item.Request().Raw()
// and every module that writes its own framing (request smuggling, desync and
// any module that sets Transfer-Encoding itself) read the original bytes and
// send them as they are.

// maxDecodedInsertionBody bounds a body decoded for insertion points: the
// requester's body read cap (pkg/http.MaxBodyRead, 30 MB), which is also the
// cap the store applies when it decodes an ingested body. A body that would
// decode past it — a compression bomb — is not decoded.
const maxDecodedInsertionBody = 30 << 20

// insertionBase is the result of prepareInsertionBase.
type insertionBase struct {
	// raw is the message points are built against: the request itself, or a
	// normalized copy owned by the caller.
	raw []byte
	// owned reports raw is a fresh buffer (no clone needed to share it).
	owned bool
	// opaqueBody reports the body could not be decoded (a transfer-coding
	// other than chunked, a stacked or unknown content-coding, malformed
	// chunks, bytes that do not decode, or a body over the cap). raw is then
	// the request unchanged and no point may touch its body: body parameters
	// are not parsed and no whole-body or new-body-parameter point is built.
	opaqueBody bool
}

// PrepareInsertionBase returns the message insertion points for request are
// built against (see above) and whether its body may be parsed for
// parameters. A request whose body is not chunked or content-encoded is
// returned as is.
func PrepareInsertionBase(request []byte) (base []byte, bodyParsable bool) {
	b := prepareInsertionBase(request)
	return b.raw, !b.opaqueBody
}

func prepareInsertionBase(request []byte) insertionBase {
	plain := insertionBase{raw: request}
	sep := FindHeaderBodySeparator(request, 0)
	if sep < 0 || !hasCodingHeader(request[:sep]) {
		return plain
	}
	headers, _, bodyOffset, err := ExtractAllHeaders(request)
	if err != nil || len(headers) == 0 {
		return plain
	}
	var te, ce []string
	kept := make([]string, 0, len(headers))
	for i, h := range headers {
		if i == 0 {
			kept = append(kept, h)
			continue
		}
		name := extractHeaderName(h)
		switch {
		case EqualsCaseInsensitive(name, "Transfer-Encoding"):
			te = append(te, headerLineValue(h))
		case EqualsCaseInsensitive(name, "Content-Encoding"):
			ce = append(ce, headerLineValue(h))
		case EqualsCaseInsensitive(name, "Content-Length"):
			// Replaced by the decoded length below.
		default:
			kept = append(kept, h)
		}
	}
	var body []byte
	if bodyOffset < len(request) {
		body = request[bodyOffset:]
	}
	if len(te) == 0 && (len(ce) == 0 || len(body) == 0) {
		return plain // nothing framed, nothing to decode
	}
	opaque := insertionBase{raw: request, opaqueBody: true}

	if len(te) > 0 {
		// Exactly one Transfer-Encoding header naming exactly chunked. Any
		// other shape (a second header, "gzip, chunked", an obfuscated
		// value) is framing this parser does not take apart.
		if len(te) != 1 || !strings.EqualFold(strings.TrimSpace(te[0]), "chunked") {
			return opaque
		}
		plainBody, err := io.ReadAll(io.LimitReader(httputil.NewChunkedReader(bytes.NewReader(body)), maxDecodedInsertionBody+1))
		if err != nil || len(plainBody) > maxDecodedInsertionBody {
			return opaque
		}
		body = plainBody
	}
	if len(ce) > 0 {
		if len(ce) != 1 {
			return opaque
		}
		switch coding := contentcoding.Normalize(ce[0]); {
		case coding == "" || coding == "identity":
		case contentcoding.Supported(coding):
			decoded, err := contentcoding.Decode(coding, body, maxDecodedInsertionBody)
			if err != nil {
				return opaque
			}
			body = decoded
		default:
			// A stacked value ("gzip, br") or an unknown coding.
			return opaque
		}
	}
	kept = append(kept, "Content-Length: "+strconv.Itoa(len(body)))
	return insertionBase{raw: BuildHttpMessage(kept, body), owned: true}
}

// hasCodingHeader reports whether the header block head carries a
// Transfer-Encoding or Content-Encoding line, without allocating: the common
// request has neither and is returned untouched.
func hasCodingHeader(head []byte) bool {
	for len(head) > 0 {
		line := head
		if i := bytes.IndexByte(head, '\n'); i >= 0 {
			line, head = head[:i], head[i+1:]
		} else {
			head = nil
		}
		for _, name := range codingHeaderPrefixes {
			if len(line) >= len(name) && bytes.EqualFold(line[:len(name)], name) {
				return true
			}
		}
	}
	return false
}

var codingHeaderPrefixes = [...][]byte{[]byte("transfer-encoding:"), []byte("content-encoding:")}

// headerLineValue returns the trimmed value of a "Name: value" header line.
func headerLineValue(line string) string {
	if i := FindColonIndex(line); i >= 0 {
		return strings.TrimSpace(line[i+1:])
	}
	return ""
}
