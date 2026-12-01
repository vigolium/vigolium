package jsext

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/grafana/sobek"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Tests for vigolium.http.graphql and graphqlSchema. The harness
// (newHelperServer, helperVM) is in api_http_helpers_test.go.

// newGraphQLServer answers every request with body.
func newGraphQLServer(t *testing.T, body string) *helperServer {
	t.Helper()
	return newHelperServer(t, func(w http.ResponseWriter, _ helperRequest) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	})
}

// graphQLBody is the JSON document a GraphQL helper posts.
type graphQLBody struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables"`
	OperationName string         `json:"operationName"`
}

func decodeGraphQLBody(t *testing.T, req helperRequest) graphQLBody {
	t.Helper()
	var body graphQLBody
	require.NoError(t, json.Unmarshal([]byte(req.Body), &body), req.Body)
	return body
}

func TestHTTPHelper_GraphQL_Query(t *testing.T) {
	srv := newGraphQLServer(t, `{"data":{"user":{"id":"7"}}}`)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `
var res = vigolium.http.graphql(BASE + "/graphql", {
  query: "query Q($id: ID!){user(id:$id){id}}",
  variables: {id: "7"},
  operation: "Q",
  headers: {"X-Test": "1"}
});
JSON.stringify({id: res.data.user.id, errors: res.errors.length, status: res.raw.status});`)
	assert.JSONEq(t, `{"id":"7","errors":0,"status":200}`, got)

	reqs := srv.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, http.MethodPost, reqs[0].Method)
	assert.Equal(t, "/graphql", reqs[0].Path)
	assert.Equal(t, "application/json", reqs[0].Header.Get("Content-Type"))
	assert.Equal(t, "1", reqs[0].Header.Get("X-Test"))
	body := decodeGraphQLBody(t, reqs[0])
	assert.Equal(t, "query Q($id: ID!){user(id:$id){id}}", body.Query)
	assert.Equal(t, "7", body.Variables["id"])
	assert.Equal(t, "Q", body.OperationName)
}

func TestHTTPHelper_GraphQL_ErrorsArray(t *testing.T) {
	srv := newGraphQLServer(t, `{"data":null,"errors":[{"message":"denied"}]}`)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `
var res = vigolium.http.graphql(BASE + "/graphql", {query: "{secret}"});
JSON.stringify({data: res.data, message: res.errors[0].message, count: res.errors.length});`)
	assert.JSONEq(t, `{"data":null,"message":"denied","count":1}`, got)
	assert.Equal(t, int32(1), srv.hits.Load())
}

func TestHTTPHelper_GraphQL_Session(t *testing.T) {
	srv := newGraphQLServer(t, `{"data":{"me":{"id":"1"}}}`)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `
var sess = vigolium.http.session({headers: {Authorization: "Bearer FAKE-TOKEN-0001"}});
var res = vigolium.http.graphql(BASE + "/graphql", {query: "{me{id}}", session: sess});
res.data.me.id;`)
	assert.Equal(t, "1", got)

	reqs := srv.requests()
	require.Len(t, reqs, 1, "the session sent the request; it was not sent a second time without it")
	assert.Equal(t, http.MethodPost, reqs[0].Method)
	assert.Equal(t, "Bearer FAKE-TOKEN-0001", reqs[0].Header.Get("Authorization"))
	assert.Equal(t, "application/json", reqs[0].Header.Get("Content-Type"))
	assert.Equal(t, "{me{id}}", decodeGraphQLBody(t, reqs[0]).Query)
}

func TestHTTPHelper_GraphQL_MissingQueryOrURL(t *testing.T) {
	srv := newGraphQLServer(t, `{"data":{}}`)
	vm := helperVM(t, srv)

	v := runJS(t, vm, `vigolium.http.graphql(BASE + "/graphql", {variables: {id: "7"}})`)
	assert.True(t, sobek.IsNull(v), "missing query: got %v", v)

	v = runJS(t, vm, `vigolium.http.graphql("", {query: "{me{id}}"})`)
	assert.True(t, sobek.IsNull(v), "empty URL: got %v", v)

	assert.Zero(t, srv.hits.Load(), "neither call reached the server")
}

// CHARACTERIZATION: the type definitions say graphql "returns null on network
// or parse error". A response body that is not JSON is not null: the result is
// an object with data null, an empty errors array and the raw response.
func TestHTTPHelper_GraphQL_NonJSONBody(t *testing.T) {
	srv := newGraphQLServer(t, `<html>not json</html>`)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `
var res = vigolium.http.graphql(BASE + "/graphql", {query: "{me{id}}"});
JSON.stringify({is_null: res === null, data: res.data, errors: res.errors, status: res.raw.status, body: res.raw.body});`)
	assert.JSONEq(t, `{"is_null":false,"data":null,"errors":[],"status":200,"body":"<html>not json</html>"}`, got)
	assert.Equal(t, int32(1), srv.hits.Load())
}

func TestHTTPHelper_GraphQLSchema_Introspection(t *testing.T) {
	srv := newGraphQLServer(t, `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`)
	vm := helperVM(t, srv)

	got := jsString(t, vm, `vigolium.http.graphqlSchema(BASE + "/graphql").queryType.name`)
	assert.Equal(t, "Query", got)

	reqs := srv.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, http.MethodPost, reqs[0].Method)
	assert.Equal(t, "/graphql", reqs[0].Path)
	assert.Equal(t, "application/json", reqs[0].Header.Get("Content-Type"))
	assert.Contains(t, decodeGraphQLBody(t, reqs[0]).Query, "__schema")
}

func TestHTTPHelper_GraphQLSchema_NoSchema(t *testing.T) {
	for name, body := range map[string]string{
		"data without __schema": `{"data":{}}`,
		"errors only":           `{"errors":[{"message":"introspection is disabled"}]}`,
		"not JSON":              `<html>not json</html>`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := newGraphQLServer(t, body)
			vm := helperVM(t, srv)

			v := runJS(t, vm, `vigolium.http.graphqlSchema(BASE + "/graphql")`)
			assert.True(t, sobek.IsNull(v), "got %v", v)
			assert.Equal(t, int32(1), srv.hits.Load(), "the introspection query was sent")
		})
	}
}
