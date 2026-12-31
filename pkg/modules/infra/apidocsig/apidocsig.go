// Package apidocsig holds the markers that identify an API documentation UI or
// an in-browser GraphQL IDE. The active modules that probe for them and the
// attack-surface scorer read the same tables.
package apidocsig

// DocUI is one API documentation UI. Every group must match (any marker of a
// group is enough): one broad product token is only a mention, a bundle, or a
// reflected route slug. Markers are lowercase.
type DocUI struct {
	Name   string
	Groups [][]string
}

// DocUIs identify real documentation loaders.
var DocUIs = []DocUI{
	{Name: "swagger-ui", Groups: [][]string{
		{`id="swagger-ui"`, `id='swagger-ui'`},
		{"swaggeruibundle", "swagger-ui-bundle.js", "swaggeruistandalonepreset"},
	}},
	{Name: "redoc", Groups: [][]string{
		{"<redoc", "redoc.init"},
		{"spec-url", "redoc.standalone.js"},
	}},
	{Name: "rapidoc", Groups: [][]string{
		{"<rapi-doc", "rapidoc"},
		{"spec-url", "specurl"},
	}},
	{Name: "stoplight-elements", Groups: [][]string{
		{"<elements-api", "stoplight-elements"},
		{"apidescriptionurl", "api-description-url"},
	}},
}

// GraphQLIDE is one in-browser GraphQL IDE and its HTML and asset markers, any
// one of which is enough on an HTML page. Markers are case-sensitive.
type GraphQLIDE struct {
	Name    string
	Markers []string
}

// GraphQLIDEs lists the recognized IDEs.
var GraphQLIDEs = []GraphQLIDE{
	{"GraphiQL", []string{
		"<title>GraphiQL", "id=\"graphiql\"", "graphiql.min.js", "graphiql.min.css",
		">GraphiQL<", "renderGraphiQL", "GraphiQL - ",
	}},
	{"GraphQL Playground", []string{
		"GraphQL Playground", "graphql-playground", "GraphQLPlayground.init", "playground.min.js",
	}},
	{"Altair GraphQL", []string{
		"AltairGraphQL", "altair.js", "<app-altair", "altair_static", "Altair GraphQL Client",
	}},
	{"GraphQL Voyager", []string{
		"GraphQL Voyager", "voyager.worker", "renderVoyager", "graphql-voyager",
	}},
	{"Apollo Sandbox", []string{
		"embeddable-sandbox", "ApolloServerPluginLandingPage", "apollographql.com/embeddable-sandbox",
	}},
}
