package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/vigolium/vigolium/internal/config"
	"github.com/vigolium/vigolium/pkg/core/egress"
	"github.com/vigolium/vigolium/pkg/core/network"
	"github.com/vigolium/vigolium/pkg/core/services"
	"github.com/vigolium/vigolium/pkg/database"
	vhttp "github.com/vigolium/vigolium/pkg/http"
	"github.com/vigolium/vigolium/pkg/types"
)

// projectFromHeader stands in for ProjectUUIDMiddleware: it puts the
// X-Project-UUID header into the request locals without a project lookup.
func projectFromHeader(c fiber.Ctx) error {
	if v := c.Get("X-Project-UUID"); v != "" {
		c.Locals(projectUUIDLocalsKey, v)
	}
	return c.Next()
}

// ingestTestRequester is a real requester for the ingest send path.
func ingestTestRequester(t *testing.T) *vhttp.Requester {
	t.Helper()
	opts := types.DefaultOptions()
	opts.Timeout = 5 * time.Second
	opts.Retries = 0
	if err := network.Init(opts); err != nil {
		t.Fatalf("network.Init: %v", err)
	}
	svc := &services.Services{Options: opts}
	svc.Egress = egress.New(egress.Config{})
	r, err := vhttp.NewRequester(opts, svc)
	if err != nil {
		t.Fatalf("NewRequester: %v", err)
	}
	t.Cleanup(r.CloseIdleConnections)
	return r
}

// hitTarget is a target that records every request it receives.
type hitTarget struct {
	srv  *httptest.Server
	mu   sync.Mutex
	hits []string // "METHOD path"
}

func newHitTarget(t *testing.T) *hitTarget {
	t.Helper()
	ht := &hitTarget{}
	ht.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ht.mu.Lock()
		ht.hits = append(ht.hits, r.Method+" "+r.URL.Path)
		ht.mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(ht.srv.Close)
	return ht
}

func (ht *hitTarget) got() []string {
	ht.mu.Lock()
	defer ht.mu.Unlock()
	return append([]string(nil), ht.hits...)
}

// REST ingest sends nothing unless fetch_responses is set; with it, only
// records inside the project's scope are sent (write methods included, as
// `ingest --fetch-responses` does), and out-of-scope records are still stored
// as request-only records when applied_on_ingest is off.
func TestIngestHTTP_FetchIsOptInAndScopeChecked(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	target := newHitTarget(t)
	inScope := target.srv.URL                                                  // 127.0.0.1:port
	outOfScope := strings.Replace(target.srv.URL, "127.0.0.1", "localhost", 1) // same listener, other host name
	writeServerProjectOverlay(t, overlayProjectA, "scope:\n  host:\n    include: [\"127.0.0.1\"]\n")

	db, repo := newPinnedTestDB(t)
	h := NewHandlers(&fakeQueue{}, db, repo, nil, ServerConfig{NoAgent: true}, config.DefaultSettings(), ingestTestRequester(t), nil)
	t.Cleanup(h.Close)
	app := fiber.New()
	app.Use(projectFromHeader)
	app.Post("/api/ingest-http", h.HandleIngestHTTP)

	post := func(body map[string]any) IngestHTTPResponse {
		t.Helper()
		status, data := postProjectJSON(t, app, "/api/ingest-http", overlayProjectA, body)
		if status != http.StatusOK {
			t.Fatalf("status %d: %s", status, data)
		}
		var resp IngestHTTPResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			t.Fatalf("decode: %v\n%s", err, data)
		}
		return resp
	}

	// Default: nothing is sent, the record is stored request-only.
	resp := post(map[string]any{"input_mode": "url", "content": inScope + "/default"})
	if resp.Imported != 1 || resp.Fetched != 0 {
		t.Fatalf("default ingest: %+v", resp)
	}
	resp = post(map[string]any{"input_mode": "curl", "content": "curl -X DELETE " + inScope + "/default-write"})
	if resp.Imported != 1 || resp.Fetched != 0 {
		t.Fatalf("default curl ingest: %+v", resp)
	}
	if hits := target.got(); len(hits) != 0 {
		t.Fatalf("ingest without fetch_responses sent %v", hits)
	}

	// Opt-in: the in-scope line is sent, the out-of-scope one is not, both stored.
	resp = post(map[string]any{
		"input_mode":      "url_file",
		"content":         inScope + "/in\n" + outOfScope + "/out\n",
		"fetch_responses": true,
	})
	if resp.Imported != 2 || resp.Fetched != 1 {
		t.Fatalf("fetch ingest: %+v", resp)
	}
	// A write method is sent like the CLI's --fetch-responses sends it.
	resp = post(map[string]any{
		"input_mode":      "curl",
		"content":         "curl -X POST " + inScope + "/write -d a=b",
		"fetch_responses": true,
	})
	if resp.Imported != 1 || resp.Fetched != 1 {
		t.Fatalf("fetch write ingest: %+v", resp)
	}
	hits := target.got()
	if strings.Join(hits, ",") != "GET /in,POST /write" {
		t.Fatalf("sent %v, want [GET /in POST /write]", hits)
	}

	var recs []database.HTTPRecord
	if err := db.NewSelect().Model(&recs).Where("project_uuid = ?", overlayProjectA).Scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	status := map[string]int{}
	for _, r := range recs {
		status[r.Hostname+" "+r.Method+" "+r.URL[strings.LastIndex(r.URL, "/"):]] = r.StatusCode
	}
	if status["127.0.0.1 GET /in"] != 200 || status["localhost GET /out"] != 0 || status["127.0.0.1 POST /write"] != 200 {
		t.Fatalf("stored records: %v", status)
	}

	// The server's --disable-fetch-response refuses every send.
	h.config.DisableFetchResponse = true
	resp = post(map[string]any{"input_mode": "url", "content": inScope + "/refused", "fetch_responses": true})
	if resp.Fetched != 0 || len(target.got()) != 2 {
		t.Fatalf("disabled server still sent: %+v %v", resp, target.got())
	}
}

// The generic DB API: no filter, search or sort on a redacted column; bad
// filters are 400; update/delete 404 a record of another project; the tables
// listing counts the request project's rows and hides admin-only tables from
// viewers.
func TestGenericDBAPI_ReviewFixes(t *testing.T) {
	db, repo := newPinnedTestDB(t)
	ctx := context.Background()
	sess := &database.OASTSession{ProjectUUID: database.DefaultProjectUUID, ServerURL: "https://oast.example", CorrelationID: "c1", SecretKey: "s3cr3t-key"}
	if _, err := db.NewInsert().Model(sess).Exec(ctx); err != nil {
		t.Fatal(err)
	}
	otherID := insertFindingReturning(t, db, "other-project")
	insertFindingReturning(t, db, database.DefaultProjectUUID)

	h := newBasicHandlers(t, ServerConfig{}, &fakeQueue{}, db, repo, nil)
	viewer := fiber.New()
	viewer.Use(func(c fiber.Ctx) error {
		c.Locals(authUserLocalsKey, &ResolvedUser{Role: RoleViewer})
		return c.Next()
	})
	viewer.Get("/api/db/tables", h.HandleListDBTables)
	viewer.Get("/api/db/tables/:table/records", h.HandleListDBRecords)
	admin := fiber.New()
	admin.Get("/api/db/tables", h.HandleListDBTables)
	admin.Put("/api/db/tables/:table/records/:id", h.HandleUpdateDBRecord)
	admin.Delete("/api/db/tables/:table/records/:id", h.HandleDeleteDBRecord)

	for _, q := range []string{
		"filter.secret_key__like=s%25",
		"filter.token=x",
		"sort=private_key",
	} {
		if status, body := doGet(t, viewer, "/api/db/tables/oast_sessions/records?"+q, nil); status != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (%s)", q, status, body)
		}
	}
	// Search never matches a redacted column.
	status, body := doGet(t, viewer, "/api/db/tables/oast_sessions/records?search=s3cr3t", nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"total":0`) {
		t.Errorf("search on the secret: %d %s", status, body)
	}
	for _, q := range []string{"filter.no_such_col=1", "filter.severity__bogus=1"} {
		if status, _ := doGet(t, viewer, "/api/db/tables/findings/records?"+q, nil); status != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", q, status)
		}
	}

	// update/delete: another project's record is 404 and untouched.
	if status, _ := doReq(t, admin, http.MethodPut, "/api/db/tables/findings/records/"+intToStr(otherID), `{"status":"fixed"}`, nil); status != http.StatusNotFound {
		t.Errorf("cross-project update: %d, want 404", status)
	}
	if status, _ := doReq(t, admin, http.MethodDelete, "/api/db/tables/findings/records/"+intToStr(otherID), "", nil); status != http.StatusNotFound {
		t.Errorf("cross-project delete: %d, want 404", status)
	}
	var f database.Finding
	if err := db.NewSelect().Model(&f).Where("id = ?", otherID).Scan(ctx); err != nil || f.Status != "draft" {
		t.Errorf("other project's finding changed: %v %+v", err, f.Status)
	}
	if status, _ := doReq(t, admin, http.MethodPut, "/api/db/tables/no_such_table/records/1", `{"a":1}`, nil); status != http.StatusNotFound {
		t.Errorf("update unknown table: %d, want 404", status)
	}
	if status, _ := doReq(t, admin, http.MethodPut, "/api/db/tables/finding_records/records/1", `{"finding_id":1}`, nil); status != http.StatusBadRequest {
		t.Errorf("update composite-PK table: %d, want 400", status)
	}

	// Tables: a viewer sees project-scoped tables with its project's counts.
	type tablesResp struct {
		Tables []database.TableInfo `json:"tables"`
	}
	counts := func(app *fiber.App, query string) map[string]database.TableInfo {
		t.Helper()
		status, body := doGet(t, app, "/api/db/tables"+query, nil)
		if status != http.StatusOK {
			t.Fatalf("tables%s: %d %s", query, status, body)
		}
		var r tablesResp
		_ = json.Unmarshal(body, &r)
		out := map[string]database.TableInfo{}
		for _, ti := range r.Tables {
			out[ti.Name] = ti
		}
		return out
	}
	v := counts(viewer, "")
	if v["findings"].RowCount != 1 || !v["findings"].ProjectScoped {
		t.Errorf("viewer findings count = %+v, want 1 project-scoped", v["findings"])
	}
	if _, ok := v["users"]; ok {
		t.Error("viewer sees the admin-only users table")
	}
	if status, _ := doGet(t, viewer, "/api/db/tables?all_projects=true", nil); status != http.StatusForbidden {
		t.Errorf("viewer all_projects: %d, want 403", status)
	}
	a := counts(admin, "?all_projects=true")
	if a["findings"].RowCount != 2 || a["findings"].ProjectScoped {
		t.Errorf("admin all_projects findings = %+v, want 2", a["findings"])
	}
	if _, ok := a["users"]; !ok {
		t.Error("admin listing lacks the users table")
	}
}
