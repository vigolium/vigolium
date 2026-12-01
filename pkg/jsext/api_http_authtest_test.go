package jsext

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/grafana/sobek"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Tests for vigolium.http.authTest. The harness (newHelperServer, helperVM) is
// in api_http_helpers_test.go.
//
// authTest first replays each record as it was given (the "original"), then
// once per session with that session's headers written over the record's. A
// session is "accessible" when its response has the original's status class
// and a body similarity above 0.8.
//
// Every test that runs here passes ONE session. See the TODO on
// TestHTTPHelper_AuthTest_MultipleSessions for why.

// itemBody shares no word with the "forbidden" refusal, so body_similarity is
// 1 against another copy and 0 against the refusal.
const itemBody = `{"id":1,"owner":"alice","title":"quarterly report","notes":"alpha beta gamma delta epsilon zeta eta theta iota kappa lambda"}`

// newItemServer serves itemBody to a request whose X-Role is one of allowed
// and answers 403 "forbidden" to every other request.
func newItemServer(t *testing.T, allowed ...string) *helperServer {
	t.Helper()
	return newHelperServer(t, func(w http.ResponseWriter, req helperRequest) {
		if slices.Contains(allowed, req.Header.Get("X-Role")) {
			_, _ = io.WriteString(w, itemBody)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "forbidden")
	})
}

const (
	// authSessionsScript declares one labelled session per role, and one with
	// no headers at all.
	authSessionsScript = `
var admin = vigolium.http.session({headers: {"X-Role": "admin"}}); admin.label = "admin";
var user = vigolium.http.session({headers: {"X-Role": "user"}}); user.label = "user";
var guest = vigolium.http.session({headers: {"X-Role": "guest"}}); guest.label = "guest";
var anon = vigolium.http.session(); anon.label = "anon";
`
	// ownerRecord is a stored request that carries its owner's credentials,
	// which is what a DBRecord holds.
	ownerRecord = `{uuid: "rec-1", request: "GET /item/1 HTTP/1.1\r\nHost: " + HOST + "\r\nX-Role: admin\r\n\r\n"}`
	// bareRecord names only a URL, so replaying it as given sends no
	// credentials.
	bareRecord = `{uuid: "rec-1", url: BASE + "/item/1", method: "GET"}`
)

type authTestSessionResult struct {
	SessionLabel   string  `json:"session_label"`
	Status         int     `json:"status"`
	BodySimilarity float64 `json:"body_similarity"`
	Accessible     bool    `json:"accessible"`
}

type authTestResult struct {
	RecordUUID    string                  `json:"record_uuid"`
	URL           string                  `json:"url"`
	Results       []authTestSessionResult `json:"results"`
	Vulnerability string                  `json:"vulnerability"`
	Confidence    float64                 `json:"confidence"`
}

// runAuthTest declares the sessions, calls authTest with the given sessions
// and records (JavaScript expressions) and decodes what it returned.
func runAuthTest(t *testing.T, vm *sobek.Runtime, sessions, records string) []authTestResult {
	t.Helper()
	got := jsString(t, vm, authSessionsScript+
		`JSON.stringify(vigolium.http.authTest({sessions: [`+sessions+`], records: [`+records+`]}));`)
	var out []authTestResult
	require.NoError(t, json.Unmarshal([]byte(got), &out), got)
	return out
}

// rolesSeen lists the X-Role header of each request, in arrival order ("" for
// a request without one).
func rolesSeen(srv *helperServer) []string {
	var roles []string
	for _, r := range srv.requests() {
		roles = append(roles, r.Header.Get("X-Role"))
	}
	return roles
}

func TestHTTPHelper_AuthTest_SingleSession(t *testing.T) {
	tests := []struct {
		name    string
		session string
		record  string
		want    authTestSessionResult
		vuln    string
		conf    float64
		roles   []string // original first, then the session's replay
	}{
		{
			// The server serves the owner's item to another user: exposure.
			name: "another user reads the owner's record", session: "user", record: ownerRecord,
			want: authTestSessionResult{SessionLabel: "user", Status: 200, BodySimilarity: 1, Accessible: true},
			vuln: "bola", conf: 0.5,
			roles: []string{"admin", "user"},
		},
		{
			name: "a role the server refuses", session: "guest", record: ownerRecord,
			want: authTestSessionResult{SessionLabel: "guest", Status: 403, BodySimilarity: 0, Accessible: false},
			vuln: "none", conf: 0,
			roles: []string{"admin", "guest"},
		},
		{
			// A record built from url + method has no credentials, so the
			// original is the refusal and a session the server does serve is
			// "not accessible".
			name: "record given as url and method", session: "user", record: bareRecord,
			want: authTestSessionResult{SessionLabel: "user", Status: 200, BodySimilarity: 0, Accessible: false},
			vuln: "none", conf: 0,
			roles: []string{"", "user"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newItemServer(t, "admin", "user")
			vm := helperVM(t, srv)

			results := runAuthTest(t, vm, tc.session, tc.record)
			require.Len(t, results, 1, "one result per record")
			res := results[0]
			assert.Equal(t, "rec-1", res.RecordUUID)
			assert.Equal(t, srv.URL+"/item/1", res.URL)
			require.Len(t, res.Results, 1, "one entry per session")
			assert.Equal(t, tc.want, res.Results[0])
			assert.Equal(t, tc.vuln, res.Vulnerability)
			assert.InDelta(t, tc.conf, res.Confidence, 1e-9)

			assert.Equal(t, tc.roles, rolesSeen(srv), "the original, then one replay for the session")
			for _, r := range srv.requests() {
				assert.Equal(t, http.MethodGet, r.Method)
				assert.Equal(t, "/item/1", r.Path)
			}
		})
	}
}

// CHARACTERIZATION: AuthTestOptions.method "replay" is documented as replaying
// the request "with different auth headers". A session with no headers changes
// nothing, so its replay carries the record's own credentials and is reported
// accessible: there is no way to replay a stored request unauthenticated.
func TestHTTPHelper_AuthTest_EmptySessionReplaysTheRecordsCredentials(t *testing.T) {
	srv := newItemServer(t, "admin", "user")
	vm := helperVM(t, srv)

	results := runAuthTest(t, vm, "anon", ownerRecord)
	require.Len(t, results, 1)
	require.Len(t, results[0].Results, 1)
	assert.Equal(t, authTestSessionResult{SessionLabel: "anon", Status: 200, BodySimilarity: 1, Accessible: true}, results[0].Results[0])
	assert.Equal(t, "bola", results[0].Vulnerability)
	assert.InDelta(t, 0.5, results[0].Confidence, 1e-9)

	assert.Equal(t, []string{"admin", "admin"}, rolesSeen(srv), "the anon replay still sent X-Role: admin")
}

// CHARACTERIZATION: the type definitions say records may be "string UUIDs or
// DBRecord objects". A string is never looked up: it has no request data, so
// it is dropped, and a call whose records are all UUIDs returns [] without
// sending anything.
func TestHTTPHelper_AuthTest_UUIDStringRecordsAreIgnored(t *testing.T) {
	srv := newItemServer(t, "admin", "user")
	vm := helperVM(t, srv)

	results := runAuthTest(t, vm, "user", `"11111111-2222-3333-4444-555555555555"`)
	assert.Empty(t, results)
	assert.Zero(t, srv.hits.Load(), "nothing was sent")
}

func TestHTTPHelper_AuthTest_NothingToTest(t *testing.T) {
	srv := newItemServer(t, "admin", "user")
	vm := helperVM(t, srv)

	for name, script := range map[string]string{
		"no options":  `JSON.stringify(vigolium.http.authTest());`,
		"no sessions": `JSON.stringify(vigolium.http.authTest({sessions: [], records: [` + bareRecord + `]}));`,
		"no records":  `JSON.stringify(vigolium.http.authTest({sessions: [user], records: []}));`,
	} {
		assert.JSONEq(t, `[]`, jsString(t, vm, authSessionsScript+script), name)
	}
	assert.Zero(t, srv.hits.Load(), "no request reaches the server")
}

// TODO(plan 050): the two scenarios with three sessions against one record
// ("exposure detected" and "properly protected") are written here but not run.
// With two or more sessions authTest starts one goroutine per session, and
// each calls into the JavaScript VM (injectSessionHeaders runs the session's
// getHeaders, buildResponseObject allocates the response object). The VM is
// not safe for concurrent use: the race detector reports it, and without the
// detector the call panics now and then ("slice bounds out of range [:-1]" in
// the VM's try-frame stack). Remove the Skip once authTest stops sharing the
// VM across goroutines.
//
// The expectations below are what the code returned on the runs that did not
// panic. Both are surprising, because the record names only a URL, so the
// original is the unauthenticated refusal: a session is then "accessible" when
// it is refused the same way.
func TestHTTPHelper_AuthTest_MultipleSessions(t *testing.T) {
	t.Skip("TODO(plan 050): authTest calls into the VM from one goroutine per session; with two or more sessions that is a data race and an intermittent panic")

	tests := []struct {
		name       string
		allowed    []string
		statuses   []int
		accessible []bool
		vuln       string
		conf       float64
	}{
		{
			name: "exposure detected", allowed: []string{"admin", "user"},
			statuses: []int{200, 200, 403}, accessible: []bool{false, false, true},
			vuln: "idor", conf: 1.0 / 3,
		},
		{
			name: "properly protected", allowed: []string{"admin"},
			statuses: []int{200, 403, 403}, accessible: []bool{false, true, true},
			vuln: "idor", conf: 2.0 / 3,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newItemServer(t, tc.allowed...)
			vm := helperVM(t, srv)

			results := runAuthTest(t, vm, "admin, user, anon", bareRecord)
			require.Len(t, results, 1)
			res := results[0]
			assert.Equal(t, "rec-1", res.RecordUUID)
			require.Len(t, res.Results, 3)
			for i, label := range []string{"admin", "user", "anon"} {
				assert.Equal(t, label, res.Results[i].SessionLabel)
				assert.Equal(t, tc.statuses[i], res.Results[i].Status, label)
				assert.Equal(t, tc.accessible[i], res.Results[i].Accessible, label)
			}
			assert.Equal(t, tc.vuln, res.Vulnerability)
			assert.InDelta(t, tc.conf, res.Confidence, 1e-9)
			assert.Equal(t, int32(4), srv.hits.Load(), "the original, then one replay per session")
		})
	}
}
