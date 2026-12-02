package modkit

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/output"
)

func paramKeyItem(t *testing.T, host, path string) *httpmsg.HttpRequestResponse {
	t.Helper()
	raw := []byte("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
	req := httpmsg.NewHttpRequestWithService(httpmsg.NewServiceSecure(host, 443, true), raw)
	return httpmsg.NewHttpRequestResponse(req, nil)
}

func TestParamFindingKey_Normalization(t *testing.T) {
	assert.Equal(t, "https://example.com/users", ParamFindingKey(paramKeyItem(t, "Example.COM", "/users?id=1")),
		"host is lowercased and the query dropped")
	assert.Equal(t, "", ParamFindingKey(nil))

	assert.Equal(t, "https://example.com/", normalizeParamFindingLocation("HTTPS", " Example.com ", ""),
		"empty path becomes / and scheme/host case folds")
	assert.Equal(t, "example.com/a", normalizeParamFindingLocation("", "example.com", "a"))
}

func TestParamFindingKey_ItemAndResultAgree(t *testing.T) {
	item := paramKeyItem(t, "example.com", "/users?id=1")
	for _, r := range []*output.ResultEvent{
		{URL: "https://EXAMPLE.com/users?id=2"},
		{Matched: "https://example.com/users"},
		{Scheme: "https", Request: "GET /users?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"},
	} {
		assert.Equal(t, ParamFindingKey(item), ParamFindingKeyFromResult(r))
	}
}

// pointsOf returns item's insertion points keyed by identity.
func pointsOf(t *testing.T, item *httpmsg.HttpRequestResponse) map[string]httpmsg.InsertionPoint {
	t.Helper()
	ips, err := httpmsg.CreateAllInsertionPoints(item.Request().Raw(), false)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]httpmsg.InsertionPoint, len(ips))
	for _, ip := range ips {
		out[httpmsg.PointID(ip)] = ip
	}
	return out
}

func TestScanContext_ParamAlreadyFound(t *testing.T) {
	item := paramKeyItem(t, "example.com", "/search?q=1&z=2")
	other := paramKeyItem(t, "example.com", "/other?q=1")
	q, z := pointsOf(t, item)["URL_PARAM:q"], pointsOf(t, item)["URL_PARAM:z"]
	otherQ := pointsOf(t, other)["URL_PARAM:q"]

	var nilCtx *ScanContext
	assert.False(t, nilCtx.ParamAlreadyFound(item, q, VulnClassXSS))
	nilCtx.MarkParamFound(item, q, VulnClassXSS) // must not panic

	bare := &ScanContext{}
	bare.MarkParamFound(item, q, VulnClassXSS)
	assert.False(t, bare.ParamAlreadyFound(item, q, VulnClassXSS), "no registry: dedup disabled")

	sc := &ScanContext{ParamFindings: &ParameterFindingRegistry{}}
	sc.MarkParamFound(item, q, VulnClassXSS)
	assert.True(t, sc.ParamAlreadyFound(item, q, VulnClassXSS))
	again := paramKeyItem(t, "EXAMPLE.com", "/search?q=2&z=3")
	assert.True(t, sc.ParamAlreadyFound(again, pointsOf(t, again)["URL_PARAM:q"], VulnClassXSS))
	assert.False(t, sc.ParamAlreadyFound(item, q, VulnClassXSSStored), "classes are independent")
	assert.False(t, sc.ParamAlreadyFound(item, z, VulnClassXSS))
	assert.False(t, sc.ParamAlreadyFound(other, otherQ, VulnClassXSS))
	assert.False(t, sc.ParamAlreadyFound(item, q, ""), "an unclassified module never skips")

	sc.NoParamDedup = true
	assert.False(t, sc.ParamDedupEnabled())
	assert.False(t, sc.ParamAlreadyFound(item, q, VulnClassXSS), "--no-param-dedup disables the skip")
}

// TestScanContext_ParamAlreadyFound_SameName: points that share a name are
// marked one by one — the second `id` of the query, a body `id` and a nested
// JSON `id` stay open after the first `id` is found. A mark that names only
// the parameter (a request-scope module's FuzzingParameter) covers them all.
func TestScanContext_ParamAlreadyFound_SameName(t *testing.T) {
	raw := []byte("POST /item?id=1&id=2 HTTP/1.1\r\nHost: example.com\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 4\r\n\r\nid=3")
	item := httpmsg.NewHttpRequestResponse(
		httpmsg.NewHttpRequestWithService(httpmsg.NewServiceSecure("example.com", 443, true), raw), nil)
	pts := pointsOf(t, item)
	first, second, body := pts["URL_PARAM:id"], pts["URL_PARAM:id#2"], pts["BODY_PARAM:id"]
	if first == nil || second == nil || body == nil {
		t.Fatalf("points: %v", pts)
	}

	sc := &ScanContext{ParamFindings: &ParameterFindingRegistry{}}
	sc.MarkParamFound(item, first, VulnClassSQLi)
	assert.True(t, sc.ParamAlreadyFound(item, first, VulnClassSQLi))
	assert.False(t, sc.ParamAlreadyFound(item, second, VulnClassSQLi), "the second id is another point")
	assert.False(t, sc.ParamAlreadyFound(item, body, VulnClassSQLi), "the body id is another point")

	sc.ParamFindings.MarkFound(ParamFindingKey(item), "id", VulnClassXSS)
	for _, ip := range []httpmsg.InsertionPoint{first, second, body} {
		assert.True(t, sc.ParamAlreadyFound(item, ip, VulnClassXSS), "a name-only mark covers %s", httpmsg.PointID(ip))
	}

	assert.Equal(t, "URL_PARAM:id#2", ParamFindingMark(&output.ResultEvent{FuzzingParameter: "id", InsertionPointID: "URL_PARAM:id#2"}))
	assert.Equal(t, "id", ParamFindingMark(&output.ResultEvent{FuzzingParameter: "id"}))
}
