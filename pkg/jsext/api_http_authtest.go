package jsext

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/grafana/sobek"
	"github.com/vigolium/vigolium/pkg/database"
	gohttp "github.com/vigolium/vigolium/pkg/http"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/jsext/api/parse"
	"github.com/vigolium/vigolium/pkg/modules/modkit"
	"go.uber.org/zap"
)

// httpAuthTestFuncDefs returns JSFuncDefs for vigolium.http.authTest.
func httpAuthTestFuncDefs() []JSFuncDef {
	return []JSFuncDef{
		{
			Namespace: NsHTTP, Name: "authTest",
			Effect:   EffectNetwork,
			Category: CatHTTP, Signature: ".authTest(opts)", Returns: "AuthTestResult[]",
			Description: "Test authorization by replaying requests with different sessions to detect IDOR/BOLA vulnerabilities.",
			Example:     `var results = vigolium.http.authTest({sessions: [adminSess, userSess], records: [record1, record2]})`,
			MakeHandler: func(vm *sobek.Runtime, opts APIOptions) func(sobek.FunctionCall) sobek.Value {
				httpClient := opts.HTTPClient
				return func(call sobek.FunctionCall) sobek.Value {
					optsVal := call.Argument(0)
					if sobek.IsUndefined(optsVal) || sobek.IsNull(optsVal) {
						return vm.NewArray()
					}
					o := optsVal.ToObject(vm)

					// Parse sessions array
					sessionsVal := o.Get("sessions")
					if sessionsVal == nil || sobek.IsUndefined(sessionsVal) || sobek.IsNull(sessionsVal) {
						return vm.NewArray()
					}
					sessionsArr := sessionsVal.ToObject(vm)
					numSessions := int(sessionsArr.Get("length").ToInteger())
					if numSessions == 0 {
						return vm.NewArray()
					}

					// Each session is a JS object with get/post/request/send + a label
					type sessionEntry struct {
						obj   *sobek.Object
						label string
					}
					sessions := make([]sessionEntry, numSessions)
					for i := range numSessions {
						sObj := sessionsArr.Get(fmt.Sprintf("%d", i)).ToObject(vm)

						label := fmt.Sprintf("session_%d", i)
						if v := sObj.Get("label"); v != nil && !sobek.IsUndefined(v) {
							label = v.String()
						}
						sessions[i] = sessionEntry{obj: sObj, label: label}
					}

					// Parse records - can be string UUIDs or objects with raw request
					recordsVal := o.Get("records")
					if recordsVal == nil || sobek.IsUndefined(recordsVal) || sobek.IsNull(recordsVal) {
						return vm.NewArray()
					}
					recordsArr := recordsVal.ToObject(vm)
					numRecords := int(recordsArr.Get("length").ToInteger())
					if numRecords == 0 {
						return vm.NewArray()
					}

					// Parse method - replay (default) or swap
					method := "replay"
					if v := o.Get("method"); v != nil && !sobek.IsUndefined(v) {
						method = v.String()
					}
					_ = method // swap mode is a future enhancement

					// Build raw requests from records
					type recordInfo struct {
						uuid   string
						url    string
						rawReq string
						// targetURL names the scheme, host and port to connect to. It
						// is set only for a request loaded from the database; empty
						// means the request itself decides (an absolute request line,
						// else its Host header).
						targetURL string
					}
					records := make([]recordInfo, 0, numRecords)
					unresolved := 0 // records with no request data that could not be loaded by UUID
					for i := range numRecords {
						item := recordsArr.Get(fmt.Sprintf("%d", i))
						if sobek.IsUndefined(item) || sobek.IsNull(item) {
							continue
						}

						itemStr := item.String()
						itemObj := item.ToObject(vm)

						// Check if it's a string (UUID) or object (DBRecord with request data)
						uuid := ""
						rawReq := ""
						recordURL := ""

						if v := itemObj.Get("uuid"); v != nil && !sobek.IsUndefined(v) {
							uuid = v.String()
						} else {
							uuid = itemStr
						}

						if v := itemObj.Get("url"); v != nil && !sobek.IsUndefined(v) {
							recordURL = v.String()
						}

						// Try to get raw request from the record
						if v := itemObj.Get("request"); v != nil && !sobek.IsUndefined(v) {
							rawReq = v.String()
						} else if v := itemObj.Get("raw_request"); v != nil && !sobek.IsUndefined(v) {
							rawReq = v.String()
						}

						// Build request from record fields if no raw request
						if rawReq == "" && recordURL != "" {
							reqMethod := "GET"
							if v := itemObj.Get("method"); v != nil && !sobek.IsUndefined(v) {
								reqMethod = v.String()
							}
							var sb strings.Builder
							host := extractHost(recordURL)
							fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\nHost: %s\r\n\r\n", reqMethod, recordURL, host)
							rawReq = sb.String()
						}

						// A record that carries no request data of its own is a
						// stored record named by UUID: a UUID string, or an object
						// with only a uuid such as ctx.record. Replay the request
						// that was captured for it.
						targetURL := ""
						if rawReq == "" {
							stored, ok := storedRequestByUUID(opts.Repository, opts.ProjectUUID, uuid)
							if !ok {
								unresolved++
								continue
							}
							rawReq, recordURL, targetURL = stored.raw, stored.url, stored.url
						}

						if recordURL == "" {
							recordURL = extractURLFromRaw(rawReq)
						}
						records = append(records, recordInfo{uuid: uuid, url: recordURL, rawReq: rawReq, targetURL: targetURL})
					}

					if unresolved > 0 {
						zap.L().Warn(authTestSkippedMsg,
							zap.Int("skipped", unresolved),
							zap.Int("records", numRecords),
							zap.Bool("database", opts.Repository != nil))
					}

					if len(records) == 0 {
						return vm.NewArray()
					}

					// One credential-free view of the requester per session, made
					// here, on the calling goroutine, before anything is sent, and
					// kept for the whole call. A view shares the transport, the rate
					// limiter and the scope checks; it has its own cookie jar, none
					// of the operator's credential headers and no live session. So a
					// session's replay carries only what the session supplies, and a
					// cookie set on one session's replay never reaches another's.
					//
					// A session whose view cannot be made is not sent at all. It must
					// never fall back to httpClient, which carries the scan's own
					// credentials.
					sessionClients := make([]*gohttp.Requester, numSessions)
					var viewErr error
					viewFailures := 0
					for si := range sessionClients {
						view, err := httpClient.CloneWithoutCredentials()
						if err != nil {
							viewErr = err
							viewFailures++
							continue
						}
						sessionClients[si] = view
					}
					if viewFailures > 0 {
						zap.L().Warn(authTestNoViewMsg,
							zap.Int("sessions", viewFailures),
							zap.Error(viewErr))
					}

					// For each record, replay with each session and collect results.
					//
					// A sobek VM is not safe for concurrent use, so every call that
					// touches it stays on this goroutine: injectSessionHeaders, which
					// runs the session's getHeaders, is called before the sends, and
					// the responses are read with plain Go. Only the HTTP exchanges
					// run concurrently.
					results := make([]interface{}, len(records))

					for ri, rec := range records {
						// Get original response first (send without auth modification)
						origStatus, origBody := rawResponseStatusBody(doRawRequestBytesTo(httpClient, rec.rawReq, rec.targetURL))

						// Build each session's request here, on the calling goroutine.
						// The record's own credential headers are removed first, so a
						// replay is authenticated only by what its session supplies.
						// The original above keeps them: it is the baseline. A record
						// that cannot be stripped has no session replays sent.
						baseReq, stripped := stripRecordCredentials(rec.rawReq)
						sessionReqs := make([]string, numSessions)
						if stripped {
							for si, sess := range sessions {
								sessionReqs[si] = injectSessionHeaders(vm, baseReq, sess.obj)
							}
						}

						// Send them concurrently, each through its session's own view
						// (no VM access in goroutines).
						slots := make([]respSlot, numSessions)
						var wg sync.WaitGroup
						for si, sessionReq := range sessionReqs {
							client := sessionClients[si]
							if client == nil || !stripped {
								// No view for this session, or no credential-free
								// request to send: report it as not sent.
								slots[si] = respSlot{err: true}
								continue
							}
							wg.Add(1)
							go func(idx int, client *gohttp.Requester, raw, target string) {
								defer wg.Done()
								slots[idx] = doRawRequestBytesTo(client, raw, target)
							}(si, client, sessionReq, rec.targetURL)
						}
						wg.Wait()

						// Score each response against the original.
						type sessionResult struct {
							label      string
							status     int
							similarity float64
							accessible bool
						}
						sessionResults := make([]sessionResult, numSessions)
						for si, slot := range slots {
							sr := sessionResult{label: sessions[si].label}
							if !slot.err {
								respStatus, respBody := rawResponseStatusBody(slot)
								sr.status = respStatus
								sr.similarity = jaccardSimilarity(origBody, respBody)

								// Heuristic: accessible if same status class + high body similarity
								if origStatus > 0 && respStatus > 0 {
									sameStatusClass := (origStatus / 100) == (respStatus / 100)
									sr.accessible = sameStatusClass && sr.similarity > 0.8
								}
							}
							sessionResults[si] = sr
						}

						// Build result object for this record
						sessResultsJS := make([]interface{}, numSessions)
						accessibleCount := 0
						for i, sr := range sessionResults {
							sessResultsJS[i] = map[string]interface{}{
								"session_label":   sr.label,
								"status":          sr.status,
								"body_similarity": sr.similarity,
								"accessible":      sr.accessible,
							}
							if sr.accessible {
								accessibleCount++
							}
						}

						// Determine vulnerability type and confidence
						vuln := "none"
						confidence := 0.0
						if accessibleCount > 0 && accessibleCount < numSessions {
							// Some sessions can access, some can't — potential IDOR
							vuln = "idor"
							confidence = float64(accessibleCount) / float64(numSessions)
						} else if accessibleCount == numSessions {
							// All sessions can access — could be BOLA if sessions have different privilege levels
							vuln = "bola"
							confidence = 0.5 // moderate — might be a public endpoint
						}

						results[ri] = map[string]interface{}{
							"record_uuid":   rec.uuid,
							"url":           rec.url,
							"results":       sessResultsJS,
							"vulnerability": vuln,
							"confidence":    confidence,
						}
					}

					return vm.ToValue(results)
				}
			},
		},
	}
}

// injectSessionHeaders extracts headers from a session JS object and injects them into a raw request.
func injectSessionHeaders(vm *sobek.Runtime, rawReq string, sessObj *sobek.Object) string {
	// Call getHeaders() on the session
	getHeadersFn, ok := sobek.AssertFunction(sessObj.Get("getHeaders"))
	if !ok {
		return rawReq
	}

	headersVal, err := getHeadersFn(sessObj)
	if err != nil || sobek.IsUndefined(headersVal) || sobek.IsNull(headersVal) {
		return rawReq
	}

	headersObj := headersVal.ToObject(vm)
	keys := headersObj.Keys()
	if len(keys) == 0 {
		return rawReq
	}

	// Parse existing request
	headerSection, body := parse.SplitHTTPMessage(rawReq)
	lines := parse.SplitHeaderLines(headerSection)
	if len(lines) == 0 {
		return rawReq
	}

	// Build header map from session (case-insensitive override)
	overrides := make(map[string]string, len(keys))
	for _, key := range keys {
		overrides[strings.ToLower(key)] = headersObj.Get(key).String()
	}
	overrideOrigKeys := make(map[string]string, len(keys))
	for _, key := range keys {
		overrideOrigKeys[strings.ToLower(key)] = key
	}

	var sb strings.Builder
	sb.WriteString(lines[0])
	sb.WriteString("\r\n")

	applied := make(map[string]bool)
	for _, line := range lines[1:] {
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			name := strings.TrimSpace(line[:idx])
			lower := strings.ToLower(name)
			if val, ok := overrides[lower]; ok {
				fmt.Fprintf(&sb, "%s: %s\r\n", name, val)
				applied[lower] = true
				continue
			}
		}
		sb.WriteString(line)
		sb.WriteString("\r\n")
	}

	// Add new headers that weren't in the original request
	for _, key := range keys {
		lower := strings.ToLower(key)
		if !applied[lower] && !strings.EqualFold(key, "host") {
			fmt.Fprintf(&sb, "%s: %s\r\n", key, headersObj.Get(key).String())
		}
	}

	sb.WriteString("\r\n")
	if body != "" {
		sb.WriteString(body)
	}
	return sb.String()
}

// rawResponseStatusBody reads the status code and body of a raw HTTP response
// with plain Go (no VM), so it is safe on any goroutine. A failed or empty
// exchange is status 0 with an empty body.
func rawResponseStatusBody(slot respSlot) (int, string) {
	if slot.err || len(slot.raw) == 0 {
		return 0, ""
	}
	resp := httpmsg.NewHttpResponse(slot.raw)
	return resp.StatusCode(), string(resp.Body())
}

// stripRecordCredentials returns rawReq without the headers that carry the
// captured identity: every header the shared credential classifier
// (redact.IsSensitiveHeader, via modkit.StripCredentialHeaders) flags, such as
// Cookie, Authorization, Proxy-Authorization, X-Api-Key and *-Token. The other
// headers and the body are kept; a request with none of them is returned
// unchanged. ok is false only when the request cannot be rewritten, and the
// caller then must not send it: falling back to rawReq would replay the
// record's own credentials as the session's.
func stripRecordCredentials(rawReq string) (stripped string, ok bool) {
	clean, err := modkit.StripCredentialHeaders([]byte(rawReq))
	if err != nil {
		return "", false
	}
	return string(clean), true
}

// jaccardSimilarity computes word-level Jaccard similarity between two strings.
func jaccardSimilarity(a, b string) float64 {
	wordRe := regexp.MustCompile(`\w+`)
	tokensA := wordRe.FindAllString(a, -1)
	tokensB := wordRe.FindAllString(b, -1)

	setA := make(map[string]bool, len(tokensA))
	for _, t := range tokensA {
		setA[strings.ToLower(t)] = true
	}
	setB := make(map[string]bool, len(tokensB))
	for _, t := range tokensB {
		setB[strings.ToLower(t)] = true
	}

	intersection := 0
	for t := range setA {
		if setB[t] {
			intersection++
		}
	}

	union := len(setA) + len(setB) - intersection
	if union == 0 {
		return 1.0
	}

	return float64(intersection) / float64(union)
}

// authTestNoViewMsg is logged once per authTest call in which a session had no
// credential-free view of the requester, so its replays were not sent.
const authTestNoViewMsg = "http.authTest: session replays not sent: no credential-free view of the requester"

// authTestSkippedMsg is logged once per authTest call that skipped records.
const authTestSkippedMsg = "http.authTest: skipped records that carry no request data and could not be loaded by UUID"

// storedRequest is the request captured for a database record.
type storedRequest struct {
	raw string // the raw HTTP request as captured
	url string // the record's URL; it also names the scheme, host and port to connect to
}

// storedRequestByUUID loads the request captured for the record with the given
// UUID. It reports false when there is no database, the UUID is empty or
// unknown, the record belongs to another project, it has no stored request, or
// its request body was compacted (the stored bytes are then no longer the
// request that was sent).
func storedRequestByUUID(repo *database.Repository, projectUUID, uuid string) (storedRequest, bool) {
	if repo == nil || uuid == "" {
		return storedRequest{}, false
	}
	rec, err := repo.GetRecordByUUID(context.Background(), uuid)
	if err != nil {
		zap.L().Debug("http.authTest: record lookup failed", zap.String("uuid", uuid), zap.Error(err))
		return storedRequest{}, false
	}
	if len(rec.RawRequest) == 0 {
		return storedRequest{}, false
	}
	if projectUUID != "" && rec.ProjectUUID != projectUUID {
		return storedRequest{}, false
	}
	if rec.BodyCompaction != nil && rec.BodyCompaction.Request != nil {
		return storedRequest{}, false
	}
	return storedRequest{raw: string(rec.RawRequest), url: rec.URL}, true
}
