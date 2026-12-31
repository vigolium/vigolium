package baas_endpoint_fingerprint

import (
	"strings"

	"github.com/vigolium/vigolium/pkg/regexgate"
)

// provider is one entry in the backend-service catalog. re matches an absolute
// endpoint URL for the provider; capture groups feed joinSubmatches() to derive
// the tenant/instance label (the recon-valuable part). category groups providers
// for tagging. regexgate skips a provider whose domain is absent from the body.
//
// Deliberately EXCLUDED from this catalog (owned by dedicated modules):
//   - Firebase domains: *.firebaseio.com, *.firebaseapp.com, *.appspot.com,
//     *.cloudfunctions.net  → firebase_fingerprint
//   - Object storage: *.s3*.amazonaws.com, storage.googleapis.com, Azure Blob,
//     etc.                    → cloud_storage_* modules
type provider struct {
	name     string   // stable id, used in dedup keys and metadata
	label    string   // human label for the finding name
	category string   // identity | baas | serverless | data | observability
	tags     []string // extra classification tags
	re       *regexgate.Regexp
}

// joinSubmatches builds the instance/tenant label from a regex match by joining
// its non-empty submatches (m[1:]) — e.g. an Okta tenant or a Cognito region.
func joinSubmatches(m []string) string {
	var parts []string
	for _, g := range m[1:] {
		if g = strings.TrimSpace(g); g != "" {
			parts = append(parts, g)
		}
	}
	return strings.Join(parts, " / ")
}

// catalog is the ordered list of recognized providers.
var catalog = []provider{
	// ---- Identity / auth -------------------------------------------------
	{
		name: "okta", label: "Okta", category: "identity",
		tags: []string{"okta", "identity", "sso", "auth"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9][a-z0-9-]{1,62})\.(?:okta|oktapreview|okta-emea)\.com`),
	},
	{
		name: "auth0", label: "Auth0", category: "identity",
		tags: []string{"auth0", "identity", "auth"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9][a-z0-9_-]{1,62})\.(?:[a-z0-9-]+\.)?auth0\.com`),
	},
	{
		name: "cognito-idp", label: "AWS Cognito (Identity Provider)", category: "identity",
		tags: []string{"cognito", "aws", "identity", "auth"},
		re:   regexgate.MustCompile(`(?i)https?://cognito-idp\.([a-z0-9-]+)\.amazonaws\.com`),
	},
	{
		name: "cognito-domain", label: "AWS Cognito (Hosted UI)", category: "identity",
		tags: []string{"cognito", "aws", "identity", "auth"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9-]+)\.auth\.([a-z0-9-]+)\.amazoncognito\.com`),
	},
	{
		name: "entra", label: "Microsoft Entra ID", category: "identity",
		tags: []string{"entra", "azure-ad", "microsoft", "identity", "auth"},
		re:   regexgate.MustCompile(`(?i)https?://login\.microsoftonline\.com/([a-z0-9][a-z0-9._-]{2,62})`),
	},
	// ---- Backend-as-a-Service -------------------------------------------
	{
		name: "supabase", label: "Supabase", category: "baas",
		tags: []string{"supabase", "baas", "postgres", "database"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9]{20})\.supabase\.(?:co|in|net)`),
	},
	{
		name: "convex", label: "Convex", category: "baas",
		tags: []string{"convex", "baas", "database"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9-]+)\.convex\.(?:cloud|site)`),
	},
	{
		name: "appwrite", label: "Appwrite", category: "baas",
		tags: []string{"appwrite", "baas"},
		re:   regexgate.MustCompile(`(?i)https?://(?:[a-z0-9-]+\.)?(?:cloud|fra|nyc|syd)\.appwrite\.io`),
	},
	{
		name: "nhost", label: "Nhost", category: "baas",
		tags: []string{"nhost", "baas", "graphql"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9]+)\.([a-z0-9-]+)\.nhost\.run`),
	},
	// ---- Serverless / functions / managed compute -----------------------
	{
		name: "lambda-url", label: "AWS Lambda Function URL", category: "serverless",
		tags: []string{"lambda", "aws", "serverless", "function"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9]{16,})\.lambda-url\.([a-z0-9-]+)\.on\.aws`),
	},
	{
		name: "appsync", label: "AWS AppSync", category: "serverless",
		tags: []string{"appsync", "aws", "graphql", "serverless"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9]{16,})\.appsync-api\.([a-z0-9-]+)\.amazonaws\.com`),
	},
	{
		name: "apigateway", label: "AWS API Gateway", category: "serverless",
		tags: []string{"api-gateway", "aws", "serverless"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9]{8,})\.execute-api\.([a-z0-9-]+)\.amazonaws\.com`),
	},
	{
		name: "cloud-run", label: "Google Cloud Run", category: "serverless",
		tags: []string{"cloud-run", "gcp", "serverless"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9-]+)\.([a-z0-9-]+)\.run\.app`),
	},
	{
		name: "azure-functions", label: "Azure App Service / Functions", category: "serverless",
		tags: []string{"azure-functions", "azure", "serverless"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9][a-z0-9-]{1,58})\.azurewebsites\.net`),
	},
	{
		name: "cf-workers", label: "Cloudflare Workers", category: "serverless",
		tags: []string{"cloudflare-workers", "cloudflare", "serverless"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9-]+)\.([a-z0-9-]+)\.workers\.dev`),
	},
	// ---- Managed data / search / CMS ------------------------------------
	{
		name: "hasura", label: "Hasura", category: "data",
		tags: []string{"hasura", "graphql", "data"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9-]+)\.hasura\.app`),
	},
	{
		name: "algolia", label: "Algolia", category: "data",
		tags: []string{"algolia", "search", "data"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9]{6,})(?:-dsn|-[0-9])?\.algolia(?:net)?\.(?:net|com)`),
	},
	{
		name: "contentful", label: "Contentful", category: "data",
		tags: []string{"contentful", "cms", "data"},
		re:   regexgate.MustCompile(`(?i)https?://(?:cdn|preview|api)\.contentful\.com/spaces/([a-z0-9]+)`),
	},
	{
		name: "sanity", label: "Sanity", category: "data",
		tags: []string{"sanity", "cms", "data"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9]+)\.api(?:cdn)?\.sanity\.io`),
	},
	{
		name: "upstash", label: "Upstash", category: "data",
		tags: []string{"upstash", "redis", "data"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9-]+)\.upstash\.io`),
	},
	{
		name: "planetscale", label: "PlanetScale", category: "data",
		tags: []string{"planetscale", "mysql", "data"},
		re:   regexgate.MustCompile(`(?i)https?://([a-z0-9-]+)\.([a-z0-9-]+)\.psdb\.cloud`),
	},
	// ---- Observability ---------------------------------------------------
	{
		name: "sentry", label: "Sentry", category: "observability",
		tags: []string{"sentry", "observability", "errors"},
		re:   regexgate.MustCompile(`(?i)https?://[a-z0-9]+@(?:o([0-9]+)\.)?ingest\.(?:[a-z]{2}\.)?sentry\.io`),
	},
}
