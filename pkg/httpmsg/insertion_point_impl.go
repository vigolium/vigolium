package httpmsg

// insertion_point_impl.go - InsertionPoint implementations
//
// This file consolidates all InsertionPoint implementations:
// - ParameterInsertionPoint: Parameter-aware insertion point with encoding
// - EncodedInsertionPoint: Insertion point with custom encoder support
// - NestedInsertionPoint: Multi-layer encoding for nested parameters
// - Batch operations: BuildRequestWithPayloads, BuildRequestWithSamePayload

import (
	"bytes"
	"fmt"
	"sort"
	"sync"
)

// sharedBaseRequest holds a read-only request buffer shared across insertion points
// from a single CreateAllInsertionPoints call. BuildRequest() never mutates baseRequest
// (it allocates a new result slice), so sharing without synchronization is safe.
//
// It also carries the request's Content-Length rewrite layout, which depends only
// on raw and is therefore identical for every insertion point built from it.
// Computing it per point meant re-scanning the header block once per parameter and
// once per nested child — three passes over the headers plus a string allocation
// per header line, each time (~3 µs / 4.9 KB / 28 allocs on a 10-header request).
type sharedBaseRequest struct {
	raw []byte
	cl  clRewrite
}

// newSharedBaseRequest wraps raw (retained by reference, never mutated) and
// precomputes the layout shared by every insertion point derived from it.
//
// Always construct through this rather than a struct literal: a zero cl is a
// valid value meaning "not eligible for the in-place rewrite", so a literal would
// silently push every derived insertion point onto the UpdateContentLength slow
// path instead of failing.
func newSharedBaseRequest(raw []byte) *sharedBaseRequest {
	return &sharedBaseRequest{raw: raw, cl: computeCLRewriteRaw(raw)}
}

// ==================== PARAMETER INSERTION POINT ====================

// ParameterInsertionPoint implements parameter-aware insertion point with encoding.
//
// This insertion point is aware of parameter types and applies appropriate encoding:
// - URL parameters: URL-encode special characters
// - Body parameters: URL-encode for application/x-www-form-urlencoded
// - JSON parameters: No encoding (raw injection)
// - XML parameters: No encoding (raw injection)
// - Cookie parameters: URL-encode
type ParameterInsertionPoint struct {
	pointIdentity
	parameter     *Param             // b: parameter object
	baseRequest   []byte             // original request (for rebuilding)
	insertionType InsertionPointType // cached insertion point type
	cl            clRewrite          // cached Content-Length patch layout (hot path)
}

// clRewrite caches the Content-Length rewrite layout for a body-style insertion
// point so BuildRequest can patch the length in place instead of calling
// UpdateContentLength — which re-parses every header (ExtractAllHeaders +
// BuildHttpMessage) on every payload. It is computed once at construction.
//
// fast is true only for the common case: the parameter requires a
// Content-Length update, the request has exactly one Content-Length header, and
// that header precedes the body. Anything else (no header, duplicate headers)
// falls back to UpdateContentLength, preserving the original behaviour exactly.
type clRewrite struct {
	fast       bool
	valueStart int // offset of the Content-Length value in baseRequest
	valueEnd   int // offset just past the Content-Length value (before CR)
	bodyOffset int // body offset in baseRequest (after the header/body separator)
}

// computeCLRewrite precomputes the in-place Content-Length patch layout for an
// insertion point. Eligibility is restricted to the common body/form/xml POST
// case; ineligible insertion points return a zero clRewrite and fall back to
// UpdateContentLength in BuildRequest.
func computeCLRewrite(baseRequest []byte, param *Param) clRewrite {
	if !param.RequiresContentLengthUpdate() {
		return clRewrite{}
	}
	return computeCLRewriteRaw(baseRequest)
}

// computeCLRewriteRaw locates the in-place Content-Length rewrite for raw: the
// body offset plus the single Content-Length value's offsets, when raw has a
// clean header block with exactly one Content-Length whose value precedes the
// body. It returns clRewrite{fast:false} otherwise (no body marker, zero or
// duplicate Content-Length, or the value past the body) so the caller takes its
// slow path. It is the shared eligibility check behind both computeCLRewrite
// (parameter splice) and replaceBodyWithCL (whole-body replace).
func computeCLRewriteRaw(raw []byte) clRewrite {
	// The same separator rule ExtractAllHeaders and UpdateContentLength use, so
	// the layout agrees with the slow path for LF-only requests too.
	bodyOffset := FindHeaderBodySeparator(raw, 0)
	if bodyOffset == -1 {
		return clRewrite{}
	}
	// Exactly one Content-Length header: 0 means UpdateContentLength would add
	// one, >1 means it would collapse duplicates — both need the slow path.
	if countHeaderOccurrences(raw, "Content-Length") != 1 {
		return clRewrite{}
	}
	offsets := GetHeaderOffsets(raw, "Content-Length")
	if offsets == nil {
		return clRewrite{}
	}
	valueStart, valueEnd := offsets[1], offsets[2]
	// The Content-Length value must lie within the header block (before body).
	if valueEnd > bodyOffset {
		return clRewrite{}
	}
	return clRewrite{fast: true, valueStart: valueStart, valueEnd: valueEnd, bodyOffset: bodyOffset}
}

// countHeaderOccurrences counts case-insensitive header-name matches in the
// header block of an HTTP message. Used once at insertion-point construction.
func countHeaderOccurrences(message []byte, name string) int {
	headers, _, _, err := ExtractAllHeaders(message)
	if err != nil {
		return 0
	}
	count := 0
	for i := 1; i < len(headers); i++ { // index 0 is the request line
		if EqualsCaseInsensitive(extractHeaderName(headers[i]), name) {
			count++
		}
	}
	return count
}

// NewParameterInsertionPoint creates a new parameter-aware insertion point.
func NewParameterInsertionPoint(request []byte, param *Param) *ParameterInsertionPoint {
	if param == nil {
		panic("Parameter cannot be nil")
	}
	if request == nil {
		panic("Request cannot be nil")
	}

	// Clone request
	requestCopy := make([]byte, len(request))
	copy(requestCopy, request)

	// Map parameter type to insertion point type
	ipType := param.ToInsertionPointType()

	return &ParameterInsertionPoint{
		parameter:     param,
		baseRequest:   requestCopy,
		insertionType: ipType,
		cl:            computeCLRewrite(requestCopy, param),
	}
}

// newParameterInsertionPointShared creates a ParameterInsertionPoint using a shared
// base request reference instead of cloning.
func newParameterInsertionPointShared(shared *sharedBaseRequest, param *Param) *ParameterInsertionPoint {
	if param == nil {
		panic("Parameter cannot be nil")
	}
	ipType := param.ToInsertionPointType()
	ip := &ParameterInsertionPoint{
		parameter:     param,
		baseRequest:   shared.raw, // shared reference, no copy
		insertionType: ipType,
	}
	// Same gate as computeCLRewrite, against the layout resolved once for the
	// whole request rather than re-derived per insertion point.
	if param.RequiresContentLengthUpdate() {
		ip.cl = shared.cl
	}
	return ip
}

// Name returns the parameter name.
func (p *ParameterInsertionPoint) Name() string {
	return p.parameter.Name()
}

// BaseValue returns the parameter's original value.
func (p *ParameterInsertionPoint) BaseValue() string {
	return p.parameter.Value()
}

// Type returns the insertion point type.
func (p *ParameterInsertionPoint) Type() InsertionPointType {
	return p.insertionType
}

// BuildRequest creates a new request with payload injected and properly encoded.
func (p *ParameterInsertionPoint) BuildRequest(payload []byte) []byte {
	// Validate payload
	if payload == nil {
		panic("Payload cannot be nil")
	}

	// Encode payload based on parameter type
	return p.buildEncoded(p.encodePayload(payload))
}

// BuildRequestPreEncoded injects a payload that is ALREADY percent-encoded the
// way it must reach the server ("%00", "%252e%252e%252f", "%0d%0a"): only the
// bytes that cannot appear literally in a request line or body are escaped
// (control bytes, space, '#', bytes >= 0x80) and '%' is kept, so the module's
// encoding arrives as written. BuildRequest escapes '%' itself, which turned
// every such payload into a double-encoded no-op.
//
// Applies to URL-encoded parameters (query, path, form body, cookie); other
// parameter types (JSON, XML) have no percent layer and fall back to
// BuildRequest.
func (p *ParameterInsertionPoint) BuildRequestPreEncoded(payload []byte) []byte {
	if payload == nil {
		panic("Payload cannot be nil")
	}
	t := p.parameter.Type()
	if t != ParamPathFolder && t != ParamPathFilename && !p.parameter.CanURLEncode() {
		return p.BuildRequest(payload)
	}
	return p.buildEncoded(appendMinimalEncoded(make([]byte, 0, len(payload)+8), payload))
}

// buildEncoded splices an already-encoded value into the base request.
func (p *ParameterInsertionPoint) buildEncoded(encoded []byte) []byte {
	startOffset := p.parameter.ValueStart()
	endOffset := p.parameter.ValueEnd()

	// Fast path: splice the payload and patch Content-Length in a single
	// allocation, avoiding a full header re-parse on every payload. This is the
	// hot path for body/form/xml fuzzing. valueEnd <= startOffset guarantees the
	// Content-Length value precedes the mutated parameter (always true for body
	// parameters, checked defensively).
	if p.cl.fast && p.cl.valueEnd <= startOffset {
		return p.buildWithContentLength(encoded, startOffset, endOffset)
	}

	result := p.splice(encoded, startOffset, endOffset)

	// Slow path: parameter needs a Content-Length update but wasn't eligible for
	// the in-place patch (e.g. no existing header, or duplicate headers).
	if p.parameter.RequiresContentLengthUpdate() {
		updated, err := UpdateContentLength(result)
		if err != nil {
			return result
		}
		result = updated
	}

	return result
}

// splice replaces the parameter value with encoded in a freshly allocated slice.
func (p *ParameterInsertionPoint) splice(encoded []byte, startOffset, endOffset int) []byte {
	return spliceBytes(p.baseRequest, startOffset, endOffset, encoded)
}

// spliceBytes returns base with base[start:end] replaced by repl, in a single
// freshly allocated slice. Shared by the parameter and header insertion-point
// fast paths.
func spliceBytes(base []byte, start, end int, repl []byte) []byte {
	result := make([]byte, len(base)-(end-start)+len(repl))
	n := copy(result, base[:start])
	n += copy(result[n:], repl)
	copy(result[n:], base[end:])
	return result
}

// buildWithContentLength splices the payload and patches the Content-Length
// value in one allocation, leaving the header in its original position. The new
// body length is derived analytically from the value-length delta, so the
// result is byte-identical to splice()+UpdateContentLength() whenever the
// Content-Length header is the last header (the common case), and otherwise
// differs only in that Content-Length keeps its original position instead of
// being moved to the end — an HTTP-semantically irrelevant difference.
func (p *ParameterInsertionPoint) buildWithContentLength(encoded []byte, startOffset, endOffset int) []byte {
	base := p.baseRequest
	cl := p.cl

	// Body length is independent of the Content-Length header's own width.
	newBodyLen := (len(base) - cl.bodyOffset) + (len(encoded) - (endOffset - startOffset))
	clStr := intToString(newBodyLen)

	resultSize := cl.valueStart + len(clStr) + (startOffset - cl.valueEnd) + len(encoded) + (len(base) - endOffset)
	result := make([]byte, resultSize)
	n := copy(result, base[:cl.valueStart])              // up to old Content-Length value
	n += copy(result[n:], clStr)                         // new Content-Length value
	n += copy(result[n:], base[cl.valueEnd:startOffset]) // rest of headers + body prefix
	n += copy(result[n:], encoded)                       // new parameter value
	copy(result[n:], base[endOffset:])                   // body suffix
	return result
}

// requestBufPool pools request buffers to reduce allocation pressure during fuzzing.
var requestBufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 0, 8*1024) // 8 KiB initial
		return &b
	},
}

// GetRequestBuffer returns a pooled buffer of at least size n.
// Caller must call PutRequestBuffer when done.
func GetRequestBuffer(n int) []byte {
	bp := requestBufPool.Get().(*[]byte)
	b := *bp
	if cap(b) >= n {
		return b[:n]
	}
	// Buffer too small — let it be GC'd and allocate a new one
	return make([]byte, n)
}

// PutRequestBuffer returns a buffer to the pool.
// Buffers larger than 1 MiB are not pooled to avoid holding excessive memory.
func PutRequestBuffer(buf []byte) {
	if cap(buf) > 1<<20 {
		return
	}
	buf = buf[:0]
	requestBufPool.Put(&buf)
}

// BuildRequestPooled creates a new request with payload injected, using a pooled buffer.
// The caller MUST call PutRequestBuffer(result) when the returned slice is no longer needed.
// This avoids per-call allocations in tight fuzzing loops.
func (p *ParameterInsertionPoint) BuildRequestPooled(payload []byte) []byte {
	if payload == nil {
		panic("Payload cannot be nil")
	}

	encoded := p.encodePayload(payload)

	startOffset := p.parameter.ValueStart()
	endOffset := p.parameter.ValueEnd()

	resultSize := len(p.baseRequest) - (endOffset - startOffset) + len(encoded)
	result := GetRequestBuffer(resultSize)

	copy(result[0:], p.baseRequest[0:startOffset])
	copy(result[startOffset:], encoded)
	copy(result[startOffset+len(encoded):], p.baseRequest[endOffset:])

	if p.parameter.RequiresContentLengthUpdate() {
		updated, err := UpdateContentLength(result)
		if err != nil {
			return result
		}
		// If UpdateContentLength returned a new slice, put the old one back
		if &updated[0] != &result[0] {
			PutRequestBuffer(result)
		}
		result = updated
	}

	return result
}

// PayloadOffsets returns the byte offsets of the payload in the built request.
func (p *ParameterInsertionPoint) PayloadOffsets(payload []byte) []int {
	if payload == nil {
		panic("Payload cannot be nil")
	}

	// Encode payload to get actual injected bytes
	encoded := p.encodePayload(payload)

	// Calculate offsets
	startOffset := p.parameter.ValueStart()
	endOffset := startOffset + len(encoded)

	return []int{startOffset, endOffset}
}

// encodePayload applies appropriate encoding based on parameter type.
func (p *ParameterInsertionPoint) encodePayload(payload []byte) []byte {
	// Use path-specific encoding for path parameters (RFC 3986)
	// Path encoding: space → %20 (not +), literal + preserved
	if p.parameter.Type() == ParamPathFolder || p.parameter.Type() == ParamPathFilename {
		return EncodePathValueBytes(payload)
	}

	if p.parameter.CanURLEncode() {
		return EncodeQueryValueBytes(payload)
	}

	// Apply type-aware encoding for JSON parameters
	if p.parameter.Type() == ParamJSON {
		return p.encodeJSONPayload(payload)
	}

	// No encoding needed (XML, etc.)
	return payload
}

// encodeJSONPayload applies type-aware encoding for JSON parameters.
func (p *ParameterInsertionPoint) encodeJSONPayload(payload []byte) []byte {
	originalType := p.parameter.JSONType()

	// Case 1: Original was STRING → always escape the payload
	if originalType == JSONTypeString {
		return escapeJSONStringContent(payload)
	}

	// Case 2: Original was non-string (bool/number/null/unknown)
	if isValidJSONPrimitive(payload) {
		return payload
	}

	// Case 3: Payload is a string that needs to be wrapped with quotes and escaped
	return wrapAsJSONString(payload)
}

// isValidJSONPrimitive checks if payload is a valid JSON primitive value.
func isValidJSONPrimitive(payload []byte) bool {
	s := string(payload)
	trimmed := s
	for len(trimmed) > 0 && trimmed[0] == ' ' {
		trimmed = trimmed[1:]
	}
	for len(trimmed) > 0 && trimmed[len(trimmed)-1] == ' ' {
		trimmed = trimmed[:len(trimmed)-1]
	}

	if trimmed == "true" || trimmed == "false" || trimmed == "null" {
		return true
	}
	return isJSONNumber(trimmed)
}

// jsonEscapeBufPool recycles bytes.Buffer instances for JSON string escaping,
// avoiding a heap allocation per call in escapeJSONStringContent.
var jsonEscapeBufPool = sync.Pool{
	New: func() any {
		b := new(bytes.Buffer)
		b.Grow(256)
		return b
	},
}

// escapeJSONStringContent escapes special characters for JSON string content.
// Uses a pooled buffer to avoid per-call allocation.
func escapeJSONStringContent(payload []byte) []byte {
	buf := jsonEscapeBufPool.Get().(*bytes.Buffer)
	buf.Reset()

	for _, b := range payload {
		switch b {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		default:
			if b < 32 {
				fmt.Fprintf(buf, `\u%04x`, b)
			} else {
				buf.WriteByte(b)
			}
		}
	}

	result := make([]byte, buf.Len())
	copy(result, buf.Bytes())
	jsonEscapeBufPool.Put(buf)
	return result
}

// wrapAsJSONString escapes content and wraps with quotes.
func wrapAsJSONString(payload []byte) []byte {
	escaped := escapeJSONStringContent(payload)
	result := make([]byte, len(escaped)+2)
	result[0] = '"'
	copy(result[1:], escaped)
	result[len(result)-1] = '"'
	return result
}

// ==================== ENCODED INSERTION POINT ====================

// EncodedInsertionPoint implements insertion point with custom encoding.
//
// This insertion point extends the base functionality with:
// 1. Custom encoder support (URL encoding, Base64, etc.)
// 2. Prefix/suffix handling
// 3. Context-aware encoding
type EncodedInsertionPoint struct {
	pointIdentity
	name          string             // insertion point name
	baseRequest   []byte             // b: original request bytes (cloned)
	startOffset   int                // q: start of replacement range
	endOffset     int                // r: end of replacement range
	baseValue     string             // f: original value at insertion point
	prefix        []byte             // l: prefix bytes to prepend to encoded payload
	encoder       Encoder            // p: encoder for payload transformation
	insertionType InsertionPointType // h: insertion point type
	// document marks a point whose base is a document embedded in another
	// parameter (set by nested discovery), not an HTTP message. Such a base has
	// no header block, so BuildRequest must not run UpdateContentLength on it:
	// any blank line inside the document would be taken for a header/body
	// separator and a Content-Length line written into the document.
	document bool
}

// NewEncodedInsertionPoint creates a new encoded insertion point over a private
// copy of request, so a caller-owned slice cannot be mutated underneath it.
func NewEncodedInsertionPoint(name string, request []byte, startOffset, endOffset int, encoder Encoder, prefix []byte, ipType InsertionPointType) *EncodedInsertionPoint {
	if request == nil {
		panic("Base request cannot be nil")
	}

	// Validation happens inside, against the clone — same length, same panics.
	ip := newEncodedInsertionPointShared(name, bytes.Clone(request), startOffset, endOffset, encoder, ipType)
	if prefix != nil {
		ip.prefix = bytes.Clone(prefix)
	}
	return ip
}

// newEncodedInsertionPointShared is NewEncodedInsertionPoint without the base
// buffer clone: buf is retained by reference and must never be mutated after
// this call. It is the child-side counterpart to newParameterInsertionPointShared.
//
// Nested discovery materializes the decoded parent value itself and hands the
// same buffer to every child of that parent, none of which writes to it
// (BuildRequest allocates a fresh result slice in buildRequestWithPayload).
// Cloning per child made retained memory quadratic in the child count — a 98 KB
// request with 2,000 nested children retained ~188 MiB, and those slices are what
// the executor's insertion-point LRU holds.
//
// Unexported deliberately: sharing is only sound when the caller owns the buffer
// and guarantees immutability for the lifetime of every derived insertion point.
func newEncodedInsertionPointShared(name string, buf []byte, startOffset, endOffset int, encoder Encoder, ipType InsertionPointType) *EncodedInsertionPoint {
	if name == "" {
		panic("Name cannot be empty")
	}
	if buf == nil {
		panic("Base request cannot be nil")
	}
	if startOffset < 0 || endOffset > len(buf) || endOffset < startOffset {
		panic("Invalid offsets")
	}
	if encoder == nil {
		panic("Encoder cannot be nil")
	}

	decodedBaseValue := encoder.Decode(buf[startOffset:endOffset])

	return &EncodedInsertionPoint{
		name:          name,
		baseRequest:   buf, // shared reference, no copy
		startOffset:   startOffset,
		endOffset:     endOffset,
		baseValue:     string(decodedBaseValue),
		prefix:        nil,
		encoder:       encoder,
		insertionType: ipType,
	}
}

// Name returns the insertion point name.
func (e *EncodedInsertionPoint) Name() string {
	return e.name
}

// BaseValue returns the encoded base value.
func (e *EncodedInsertionPoint) BaseValue() string {
	return e.baseValue
}

// Type returns the type constant.
func (e *EncodedInsertionPoint) Type() InsertionPointType {
	return e.insertionType
}

// BuildRequest creates a new request with payload injected and encoded.
func (e *EncodedInsertionPoint) BuildRequest(payload []byte) []byte {
	if payload == nil {
		panic("Payload cannot be nil")
	}

	// Build payload with prefix if present
	payloadWithPrefix := e.buildPayload(payload)

	// Encode the payload
	offsets := []int{0, len(payloadWithPrefix)}
	encodedPayload := e.encoder.Encode(payloadWithPrefix, offsets)

	// Build request by replacing [startOffset:endOffset] with encoded payload
	result := e.buildRequestWithPayload(encodedPayload)

	// Update Content-Length if insertion type requires it. A nested document
	// is not an HTTP message; its parent's BuildRequest fixes the real one.
	if !e.document && InsertionPointRequiresContentLengthUpdate(e.insertionType) {
		updated, err := UpdateContentLength(result)
		if err != nil {
			return result
		}
		result = updated
	}

	return result
}

// PayloadOffsets returns the byte offsets of the payload in the built request.
func (e *EncodedInsertionPoint) PayloadOffsets(payload []byte) []int {
	if payload == nil {
		panic("Payload cannot be nil")
	}

	// Build payload with prefix if present
	payloadWithPrefix := e.buildPayload(payload)

	// Encode payload with offset tracking
	offsets := []int{0, len(payloadWithPrefix)}
	e.encoder.Encode(payloadWithPrefix, offsets)

	// Adjust offsets for startOffset
	offsets[0] += e.startOffset
	offsets[1] += e.startOffset

	return offsets
}

// buildPayload prepends prefix to payload if present.
func (e *EncodedInsertionPoint) buildPayload(payload []byte) []byte {
	if len(e.prefix) == 0 {
		return payload
	}

	result := make([]byte, len(e.prefix)+len(payload))
	copy(result[0:], e.prefix)
	copy(result[len(e.prefix):], payload)

	return result
}

// buildRequestWithPayload builds request by replacing [startOffset:endOffset] with encoded payload.
func (e *EncodedInsertionPoint) buildRequestWithPayload(encodedPayload []byte) []byte {
	resultSize := e.startOffset + len(encodedPayload) + (len(e.baseRequest) - e.endOffset)
	result := make([]byte, resultSize)

	// Copy prefix: request[0:startOffset]
	copy(result[0:], e.baseRequest[0:e.startOffset])

	// Copy encoded payload
	copy(result[e.startOffset:], encodedPayload)

	// Copy suffix: request[endOffset:]
	copy(result[e.startOffset+len(encodedPayload):], e.baseRequest[e.endOffset:])

	return result
}

// GetEncoder returns the current encoder.
func (e *EncodedInsertionPoint) GetEncoder() Encoder {
	return e.encoder
}

// SetEncoder sets a new encoder.
func (e *EncodedInsertionPoint) SetEncoder(encoder Encoder) {
	if encoder == nil {
		panic("Encoder cannot be nil")
	}
	e.encoder = encoder
}

// ==================== NESTED INSERTION POINT ====================

// NestedInsertionPoint implements insertion point for nested parameters with multi-layer encoding.
//
// This handles parameters containing embedded parameters in different formats
// (e.g., URL parameter containing JSON, Cookie containing URL-encoded data).
//
// The critical feature is the inner-to-outer encoding chain:
//  1. Apply encoding to child parameter (innermost) → get encoded1
//  2. Apply encoding to parent parameter with encoded1 as input → get encoded2
//  3. Return encoded2 (double-encoded result)
type NestedInsertionPoint struct {
	pointIdentity
	parentParam  InsertionPoint        // p: outer insertion point
	parentNested *NestedInsertionPoint // parent nested IP if multi-level chain
	childParam   InsertionPoint        // n: inner insertion point
	buildState   int                   // o: depth counter for nested traversal
	baseRequest  []byte                // base request bytes
	// layers are the encodings wrapped around the child document inside the
	// parent value (e.g. base64), applied innermost-first to the child's built
	// document before the parent encodes it. Set at discovery.
	layers []Encoder
}

// NewNestedInsertionPoint creates a new nested insertion point.
func NewNestedInsertionPoint(request []byte, parentParam, childParam InsertionPoint) *NestedInsertionPoint {
	requestCopy := make([]byte, len(request))
	copy(requestCopy, request)

	return &NestedInsertionPoint{
		parentParam:  parentParam,
		parentNested: nil,
		childParam:   childParam,
		buildState:   0,
		baseRequest:  requestCopy,
	}
}

// NewNestedInsertionPointFromIP creates a nested insertion point where the parent is another nested IP.
func NewNestedInsertionPointFromIP(request []byte, parentNested *NestedInsertionPoint, childParam InsertionPoint) *NestedInsertionPoint {
	requestCopy := make([]byte, len(request))
	copy(requestCopy, request)

	return &NestedInsertionPoint{
		parentParam:  parentNested.childParam,
		parentNested: parentNested,
		childParam:   childParam,
		buildState:   0,
		baseRequest:  requestCopy,
	}
}

// newNestedInsertionPointShared creates a NestedInsertionPoint using a shared
// base request reference instead of cloning.
func newNestedInsertionPointShared(shared *sharedBaseRequest, parentParam, childParam InsertionPoint) *NestedInsertionPoint {
	return &NestedInsertionPoint{
		parentParam:  parentParam,
		parentNested: nil,
		childParam:   childParam,
		buildState:   0,
		baseRequest:  shared.raw,
	}
}

// Name returns the child parameter name (the innermost parameter being tested).
func (n *NestedInsertionPoint) Name() string {
	return n.childParam.Name()
}

// BaseValue returns the child parameter's original value.
func (n *NestedInsertionPoint) BaseValue() string {
	return n.childParam.BaseValue()
}

// Type returns the child parameter's insertion point type.
func (n *NestedInsertionPoint) Type() InsertionPointType {
	return n.childParam.Type()
}

// BuildRequest creates request with payload injected through nested encoding chain.
func (n *NestedInsertionPoint) BuildRequest(payload []byte) []byte {
	// Step 1: Apply child encoding to get the child's encoded value
	childEncodedValue := n.getChildEncodedValue(payload)

	// Step 2: Apply parent encoding with the child's encoded value as payload
	return n.parentParam.BuildRequest(childEncodedValue)
}

// PayloadOffsets returns the byte offsets of the payload in the built request.
func (n *NestedInsertionPoint) PayloadOffsets(payload []byte) []int {
	childEncodedValue := n.getChildEncodedValue(payload)
	return n.parentParam.PayloadOffsets(childEncodedValue)
}

// getChildEncodedValue gets the encoded value from the child insertion point,
// re-wrapped in the layers the parent value carried it in (innermost first).
func (n *NestedInsertionPoint) getChildEncodedValue(payload []byte) []byte {
	v := n.childParam.BuildRequest(payload)
	for _, layer := range n.layers {
		v = layer.Encode(v, []int{0, len(v)})
	}
	return v
}

// EncodingChain returns the list of encoding transformations applied.
func (n *NestedInsertionPoint) EncodingChain() string {
	parentName := "parent"
	childName := "child"

	switch p := n.parentParam.(type) {
	case *ParameterInsertionPoint:
		parentName = p.parameter.Type().String()
	case *EncodedInsertionPoint:
		parentName = "Encoded"
	case *NestedInsertionPoint:
		parentName = p.EncodingChain()
	}

	switch c := n.childParam.(type) {
	case *ParameterInsertionPoint:
		childName = c.parameter.Type().String()
	case *EncodedInsertionPoint:
		childName = "Encoded"
	case *NestedInsertionPoint:
		childName = c.EncodingChain()
	}

	return parentName + " → " + childName
}

// SetBuildState sets the build state (depth counter for stack traversal).
func (n *NestedInsertionPoint) SetBuildState(state int) {
	n.buildState = state
}

// BuildState returns the current build state.
func (n *NestedInsertionPoint) BuildState() int {
	return n.buildState
}

// UnwrapChain unwraps a nested insertion point chain to find the root parent.
func UnwrapChain(ip InsertionPoint) InsertionPoint {
	current := ip

	for {
		if nested, ok := current.(*NestedInsertionPoint); ok {
			if nested.parentNested != nil {
				current = UnwrapChain(nested.parentNested)
			} else {
				current = nested.parentParam
			}
		} else {
			break
		}
	}

	return current
}

// ==================== BATCH OPERATIONS ====================

// PayloadMap maps insertion points to their payloads.
type PayloadMap map[InsertionPoint][]byte

// injectionSpec holds the data needed to perform a single injection.
type injectionSpec struct {
	ip          InsertionPoint
	payload     []byte
	startOffset int
	endOffset   int
	encoded     []byte
	isNested    bool
	needsCL     bool
}

// offsetDelta tracks how much offsets shift at each position after a replacement.
type offsetDelta struct {
	position int
	delta    int
}

// BuildRequestWithPayloads injects custom payloads into multiple params simultaneously.
// Each insertion point applies its own encoding automatically based on parameter type.
//
// If conflicting IPs exist (e.g., nested IP and its parent both in payloads),
// automatically splits into multiple requests - one per non-conflicting group.
func BuildRequestWithPayloads(request []byte, payloads PayloadMap) ([][]byte, error) {
	if len(payloads) == 0 {
		return [][]byte{request}, nil
	}
	// The points' offsets are into the base the factory built them on: the
	// normalized message when request is chunked or content-encoded.
	request = prepareInsertionBase(request).raw

	groups := splitIntoNonConflictingGroups(payloads)

	results := make([][]byte, 0, len(groups))
	for _, group := range groups {
		result, err := buildSingleRequest(request, group)
		if err != nil {
			return nil, err
		}
		results = append(results, result)
	}

	return results, nil
}

// conflictPair represents a conflict between a nested IP and its parent.
type conflictPair struct {
	parent InsertionPoint
	nested *NestedInsertionPoint
}

// splitIntoNonConflictingGroups splits payloads into groups where each group has no internal conflicts.
func splitIntoNonConflictingGroups(payloads PayloadMap) []PayloadMap {
	var conflicts []conflictPair
	for ip := range payloads {
		if nested, ok := ip.(*NestedInsertionPoint); ok {
			if _, exists := payloads[nested.parentParam]; exists {
				conflicts = append(conflicts, conflictPair{nested.parentParam, nested})
			}
		}
	}

	nestedByParent := make(map[InsertionPoint][]*NestedInsertionPoint)
	for ip := range payloads {
		if nested, ok := ip.(*NestedInsertionPoint); ok {
			nestedByParent[nested.parentParam] = append(nestedByParent[nested.parentParam], nested)
		}
	}

	var sameParentConflicts [][]*NestedInsertionPoint
	for _, nestedList := range nestedByParent {
		if len(nestedList) > 1 {
			sameParentConflicts = append(sameParentConflicts, nestedList)
		}
	}

	if len(conflicts) == 0 && len(sameParentConflicts) > 0 {
		return splitBySameParentConflicts(payloads, sameParentConflicts)
	}

	if len(conflicts) == 0 {
		return []PayloadMap{payloads}
	}

	conflictingIPs := make(map[InsertionPoint]bool)
	for _, c := range conflicts {
		conflictingIPs[c.parent] = true
		conflictingIPs[c.nested] = true
	}

	nonConflicting := PayloadMap{}
	for ip, payload := range payloads {
		if !conflictingIPs[ip] {
			nonConflicting[ip] = payload
		}
	}

	var groups []PayloadMap
	numCombinations := 1 << len(conflicts)
	for i := 0; i < numCombinations; i++ {
		group := PayloadMap{}
		for ip, payload := range nonConflicting {
			group[ip] = payload
		}
		for j, c := range conflicts {
			if (i>>j)&1 == 0 {
				group[c.parent] = payloads[c.parent]
			} else {
				group[c.nested] = payloads[c.nested]
			}
		}
		groups = append(groups, group)
	}

	if len(sameParentConflicts) > 0 {
		var finalGroups []PayloadMap
		for _, group := range groups {
			nestedByParentInGroup := make(map[InsertionPoint][]*NestedInsertionPoint)
			for ip := range group {
				if nested, ok := ip.(*NestedInsertionPoint); ok {
					nestedByParentInGroup[nested.parentParam] = append(nestedByParentInGroup[nested.parentParam], nested)
				}
			}
			var conflictsInGroup [][]*NestedInsertionPoint
			for _, nestedList := range nestedByParentInGroup {
				if len(nestedList) > 1 {
					conflictsInGroup = append(conflictsInGroup, nestedList)
				}
			}
			if len(conflictsInGroup) > 0 {
				splitGroups := splitBySameParentConflicts(group, conflictsInGroup)
				finalGroups = append(finalGroups, splitGroups...)
			} else {
				finalGroups = append(finalGroups, group)
			}
		}
		return finalGroups
	}

	return groups
}

// splitBySameParentConflicts handles the case where multiple nested IPs share the same parent.
func splitBySameParentConflicts(payloads PayloadMap, conflicts [][]*NestedInsertionPoint) []PayloadMap {
	conflictingIPs := make(map[InsertionPoint]bool)
	for _, nestedList := range conflicts {
		for _, nested := range nestedList {
			conflictingIPs[nested] = true
		}
	}

	nonConflicting := PayloadMap{}
	for ip, payload := range payloads {
		if !conflictingIPs[ip] {
			nonConflicting[ip] = payload
		}
	}

	var groups []PayloadMap
	generateCombinations(conflicts, 0, nonConflicting, payloads, &groups)

	return groups
}

// generateCombinations recursively generates all combinations of nested IPs.
func generateCombinations(conflicts [][]*NestedInsertionPoint, idx int, current PayloadMap, payloads PayloadMap, groups *[]PayloadMap) {
	if idx >= len(conflicts) {
		group := PayloadMap{}
		for ip, payload := range current {
			group[ip] = payload
		}
		*groups = append(*groups, group)
		return
	}

	for _, nested := range conflicts[idx] {
		current[nested] = payloads[nested]
		generateCombinations(conflicts, idx+1, current, payloads, groups)
		delete(current, nested)
	}
}

// buildSingleRequest builds a single request with non-conflicting payloads.
func buildSingleRequest(request []byte, payloads PayloadMap) ([]byte, error) {
	if len(payloads) == 0 {
		return request, nil
	}

	var nestedSpecs []injectionSpec
	var simpleSpecs []injectionSpec
	var headerSpecs []injectionSpec

	for ip, payload := range payloads {
		spec := injectionSpec{
			ip:      ip,
			payload: payload,
		}

		switch ip.(type) {
		case *NestedInsertionPoint:
			spec.isNested = true
			nestedSpecs = append(nestedSpecs, spec)
		case *HeaderInsertionPoint:
			// No value range to splice: applied by header name, below.
			headerSpecs = append(headerSpecs, spec)
		default:
			start, end := getInsertionPointOffsets(ip)
			if start < 0 || end < 0 {
				// Dropping it silently would return a request that looks built
				// but does not carry this payload.
				return nil, fmt.Errorf("insertion point %q (%s) cannot be combined in a batch build", ip.Name(), ip.Type())
			}

			spec.startOffset = start
			spec.endOffset = end
			spec.encoded = encodePayloadForIP(ip, payload)
			spec.needsCL = InsertionPointRequiresContentLengthUpdate(ip.Type())

			simpleSpecs = append(simpleSpecs, spec)
		}
	}

	result, deltas := batchReplaceByOffset(request, simpleSpecs)

	for _, spec := range nestedSpecs {
		result, deltas = rebuildNestedRequest(result, spec.ip.(*NestedInsertionPoint), spec.payload, deltas)
	}

	// Header points go last and by name, so they need no offset bookkeeping:
	// every offset-based splice above is already done. Sorted, because map
	// iteration order would otherwise decide where appended headers land.
	sort.Slice(headerSpecs, func(i, j int) bool {
		return ToLowerString(headerSpecs[i].ip.Name()) < ToLowerString(headerSpecs[j].ip.Name())
	})
	for _, spec := range headerSpecs {
		updated, err := AddOrReplaceHeader(result, spec.ip.Name(), string(spec.payload))
		if err != nil {
			return nil, fmt.Errorf("apply header point %q: %w", spec.ip.Name(), err)
		}
		result = updated
	}

	return result, nil
}

// getInsertionPointOffsets extracts start and end offsets from an insertion point.
func getInsertionPointOffsets(ip InsertionPoint) (start, end int) {
	switch v := ip.(type) {
	case *ParameterInsertionPoint:
		return v.parameter.ValueStart(), v.parameter.ValueEnd()
	case *EncodedInsertionPoint:
		return v.startOffset, v.endOffset
	case *HeaderInsertionPoint:
		// A header point has no value range: buildSingleRequest applies it by
		// name with AddOrReplaceHeader instead of splicing by offset.
		_ = v
		return -1, -1
	default:
		return -1, -1
	}
}

// encodePayloadForIP encodes a payload according to the insertion point's encoding rules.
func encodePayloadForIP(ip InsertionPoint, payload []byte) []byte {
	switch v := ip.(type) {
	case *ParameterInsertionPoint:
		// The same encoder BuildRequest uses (path, query, JSON-aware), so a
		// batch build matches a single build.
		return v.encodePayload(payload)
	case *EncodedInsertionPoint:
		payloadWithPrefix := payload
		if len(v.prefix) > 0 {
			payloadWithPrefix = make([]byte, len(v.prefix)+len(payload))
			copy(payloadWithPrefix[0:], v.prefix)
			copy(payloadWithPrefix[len(v.prefix):], payload)
		}
		offsets := []int{0, len(payloadWithPrefix)}
		return v.encoder.Encode(payloadWithPrefix, offsets)
	default:
		return payload
	}
}

// batchReplaceByOffset performs batch replacement on a request, splicing every
// spec's encoded payload into its [startOffset,endOffset) range.
//
// It does this in a SINGLE allocation: the previous implementation reallocated a
// fresh full-size request slice per spec inside the loop (N specs → N
// full-request allocations, each immediately discarded), which on the active-
// fuzzing hot path was a dominant allocation source. Specs come from distinct
// insertion points (distinct parameter value ranges), so they are
// non-overlapping; we sort ascending and apply all splices in one forward pass
// into one buffer sized from the precomputed total length delta. An overlapping
// spec (a logic error that shouldn't occur for real insertion points) is skipped
// rather than corrupting the walk.
func batchReplaceByOffset(request []byte, specs []injectionSpec) ([]byte, []offsetDelta) {
	if len(specs) == 0 {
		return request, nil
	}

	sort.Slice(specs, func(i, j int) bool {
		return specs[i].startOffset < specs[j].startOffset
	})

	// Pass 1: keep valid, non-overlapping specs; accumulate the total size delta,
	// the per-spec deltas, and whether any spec needs a Content-Length update.
	// adjustOffset (the sole consumer of deltas) sums by position, so the
	// ascending order here is equivalent to the previous descending order. The
	// kept specs are compacted in place into specs[:n] (specs is already sorted
	// and owned by this call), avoiding a second slice allocation.
	totalDelta := 0
	needsContentLengthUpdate := false
	var deltas []offsetDelta
	prevEnd := 0
	n := 0
	for _, spec := range specs {
		if spec.startOffset < 0 || spec.endOffset > len(request) || spec.startOffset > spec.endOffset {
			continue
		}
		if spec.startOffset < prevEnd {
			continue // overlapping spec — skip to keep the single-pass walk well-defined
		}
		prevEnd = spec.endOffset

		sizeDiff := len(spec.encoded) - (spec.endOffset - spec.startOffset)
		totalDelta += sizeDiff
		if sizeDiff != 0 {
			deltas = append(deltas, offsetDelta{position: spec.startOffset, delta: sizeDiff})
		}
		if spec.needsCL {
			needsContentLengthUpdate = true
		}
		specs[n] = spec
		n++
	}
	valid := specs[:n]

	// Pass 2: one allocation, one forward copy of [original prefix | encoded]*
	// segments followed by the trailing remainder.
	result := make([]byte, len(request)+totalDelta)
	w, r := 0, 0
	for _, spec := range valid {
		w += copy(result[w:], request[r:spec.startOffset])
		w += copy(result[w:], spec.encoded)
		r = spec.endOffset
	}
	copy(result[w:], request[r:])

	if needsContentLengthUpdate {
		if updated, err := UpdateContentLength(result); err == nil {
			result = updated
		}
	}

	return result, deltas
}

// adjustOffset calculates the adjusted offset after applying offset deltas.
func adjustOffset(originalOffset int, deltas []offsetDelta) int {
	adjusted := originalOffset
	for _, d := range deltas {
		if d.position < originalOffset {
			adjusted += d.delta
		}
	}
	return adjusted
}

// rebuildNestedRequest applies a nested insertion point's payload to a request.
func rebuildNestedRequest(currentRequest []byte, nestedIP *NestedInsertionPoint, payload []byte, deltas []offsetDelta) ([]byte, []offsetDelta) {
	childEncoded := nestedIP.getChildEncodedValue(payload)

	parentStart, parentEnd := getInsertionPointOffsets(nestedIP.parentParam)
	if parentStart < 0 || parentEnd < 0 {
		return currentRequest, deltas
	}

	adjustedStart := adjustOffset(parentStart, deltas)
	adjustedEnd := adjustOffset(parentEnd, deltas)

	parentEncoded := encodePayloadForIP(nestedIP.parentParam, childEncoded)

	spec := injectionSpec{
		startOffset: adjustedStart,
		endOffset:   adjustedEnd,
		encoded:     parentEncoded,
		needsCL:     InsertionPointRequiresContentLengthUpdate(nestedIP.parentParam.Type()),
	}

	result, _ := batchReplaceByOffset(currentRequest, []injectionSpec{spec})

	mergedDeltas := append(deltas, offsetDelta{
		position: parentStart,
		delta:    len(parentEncoded) - (parentEnd - parentStart),
	})

	return result, mergedDeltas
}

// BuildRequestWithSamePayload injects the same payload into all insertion points.
func BuildRequestWithSamePayload(request []byte, insertionPoints []InsertionPoint, payload []byte) ([][]byte, error) {
	payloads := make(PayloadMap, len(insertionPoints))
	for _, ip := range insertionPoints {
		payloads[ip] = payload
	}
	return BuildRequestWithPayloads(request, payloads)
}
