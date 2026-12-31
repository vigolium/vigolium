package surface_scoring

import (
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// archetype is one kind of page a sweep or a scan meets, as wire bytes.
type archetype struct {
	name    string
	req     reqSpec
	status  int
	headers map[string]string
	body    string
}

func (a archetype) item(t testing.TB) *httpmsg.HttpRequestResponse {
	t.Helper()
	rs := a.req
	if rs.rawURL == "" {
		rs.rawURL = "https://www.shop.example/"
	}
	status := a.status
	if status == 0 {
		status = 200
	}
	headers := map[string]string{"Content-Type": "text/html; charset=utf-8"}
	for k, v := range a.headers {
		headers[k] = v
	}
	return buildItemWith(t, rs, status, headers, a.body)
}

func page(title, body string) string {
	return "<!DOCTYPE html><html><head><title>" + title + "</title></head><body>" + body + "</body></html>"
}

var navLinks = strings.Repeat(`<a href="/p">Page</a> `, 20)

var jsonCT = map[string]string{"Content-Type": "application/json"}

const loginForm = `<form action="/session" method="post"><input name="user"><input type="password" name="pw"></form>`

// archetypes is the corpus the ordering assertions and the before/after table
// are written against.
var archetypes = []archetype{
	// -- exposed tools --
	{name: "jenkins-open", headers: map[string]string{"X-Jenkins": "2.401.1", "Server": "Jetty(10.0.13)"},
		body: page("Dashboard [Jenkins]", navLinks)},
	{name: "jenkins-login", headers: map[string]string{"X-Jenkins": "2.401.1", "Server": "Jetty(10.0.13)"},
		body: page("Sign in [Jenkins]", `<form action="j_spring_security_check" method=post><input name=j_username><input type=password name=j_password></form>`)},
	{name: "jenkins-403", status: 403, headers: map[string]string{"X-Jenkins": "2.401.1", "Server": "Jetty(10.0.13)"},
		body: `<html><head><meta http-equiv='refresh' content='1;url=/login?from=%2F'/></head><body>Authentication required</body></html>`},
	{name: "grafana-login", req: reqSpec{rawURL: "https://g.example/login"}, headers: map[string]string{"Cache-Control": "no-store"},
		body: page("Grafana", `<div id="reactRoot"></div><script>window.grafanaBootData={settings:{buildInfo:{version:'9.1.0'}}}</script>`)},
	{name: "phpmyadmin-login", headers: map[string]string{"Set-Cookie": "phpMyAdmin=abc; path=/"},
		body: page("phpMyAdmin", `<form method=post action="index.php" name="login_form"><input name=pma_username><input type=password name=pma_password></form>`)},
	{name: "prometheus-open", body: page("Prometheus Time Series Collection and Processing Server", `<div id="root"></div>`)},
	{name: "elasticsearch-open", headers: jsonCT, body: `{"name":"n1","cluster_name":"prod","version":{"number":"7.10.2"},"tagline":"You Know, for Search"}`},
	{name: "k8s-api-403", status: 403, headers: jsonCT,
		body: `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"forbidden: User \"system:anonymous\" cannot get path \"/\"","reason":"Forbidden","code":403}`},
	{name: "tomcat-manager-links", body: page("Apache Tomcat/9.0.30", `<h1>If you're seeing this, you've successfully installed Tomcat. Congratulations!</h1><a href="/manager/html">Manager App</a><a href="/host-manager/html">Host Manager</a>`)},
	{name: "vpn-globalprotect", body: page("GlobalProtect Portal", `<form action="/global-protect/login.esp" method=post><input name=user><input type=password name=passwd></form>`)},
	{name: "vpn-fortinet", req: reqSpec{rawURL: "https://gw.example/remote/login?lang=en"}, body: page("Please Login", `<script src="/remote/fgt_lang?lang=en"></script><form action="/remote/logincheck"><input type=password name=credential></form>`)},
	{name: "vpn-ivanti-redirect", status: 302, headers: map[string]string{"Location": "/dana-na/auth/url_default/welcome.cgi"}},
	{name: "vpn-citrix", body: page("NetScaler Gateway", `<script src="/vpn/js/rdx.js"></script><input type="password">`)},
	{name: "printer-hp", headers: map[string]string{"Server": "HP HTTP Server; HP LaserJet Pro M404n"}, body: page("HP LaserJet Pro M404n", `<a href="/hp/device/InternalPages">Settings</a>`)},
	{name: "camera-hikvision", headers: map[string]string{"Server": "DNVRS-Webs"}, body: page("index", `<script>window.location.href = "/doc/page/login.asp?_" + (new Date()).getTime();</script>`)},
	{name: "idrac", body: page("iDRAC9 - Login", `<input type=password>`)},

	// -- leaks --
	{name: "django-debug", status: 500, headers: map[string]string{"Server": "WSGIServer/0.2 CPython/3.9"},
		body: page("ImproperlyConfigured at /", "<pre>Traceback (most recent call last):\n  File \"/app/views.py\", line 3, in index</pre>You're seeing this error because you have <code>DEBUG = True</code> in your Django settings file.")},
	{name: "django-debug-404", status: 404, body: page("Page not found at /", "<table><tr><th>Request Method:</th><td>GET</td></tr><tr><th>Request URL:</th><td>http://x/</td></tr></table><p>Using the URLconf defined in <code>app.urls</code>, Django tried these URL patterns</p>You're seeing this error because you have <code>DEBUG = True</code> in your Django settings file.")},
	{name: "java-stacktrace", status: 500, body: page("Error", "<pre>java.lang.NullPointerException\n\tat com.acme.A.run(A.java:12)\n\tat com.acme.B.run(B.java:44)\n\tat com.acme.C.run(C.java:9)\n</pre>")},
	{name: "laravel-ignition", status: 500, body: page("🧨 Undefined variable", `<script>window.ignite({"report":{"exception_class":"ErrorException"}})</script>`)},
	{name: "werkzeug-debugger", status: 500, body: page("NameError // Werkzeug Debugger", `<script>EVALEX = true, SECRET = "x";</script>`)},
	{name: "phpinfo", body: page("PHP 8.1.2 - phpinfo()", `<table><tr><td><h1 class="p">PHP Version 8.1.2</h1></td></tr></table><h2>Configuration</h2>`)},
	{name: "actuator", req: reqSpec{rawURL: "https://svc.example/actuator"}, headers: map[string]string{"Content-Type": "application/vnd.spring-boot.actuator.v3+json"},
		body: `{"_links":{"self":{"href":"https://svc.example/actuator","templated":false},"env":{"href":"https://svc.example/actuator/env"},"heapdump":{"href":"https://svc.example/actuator/heapdump"}}}`},
	{name: "server-status", req: reqSpec{rawURL: "https://w.example/server-status"}, body: page("Apache Status", `<h1>Apache Server Status for w.example (via 10.0.0.1)</h1>`)},
	{name: "metrics", req: reqSpec{rawURL: "https://w.example/metrics"}, headers: map[string]string{"Content-Type": "text/plain; version=0.0.4"}, body: "# HELP go_goroutines Number of goroutines.\n# TYPE go_goroutines gauge\ngo_goroutines 8\n"},
	{name: "dirlist-sensitive", headers: map[string]string{"Server": "nginx"},
		body: "<html><head><title>Index of /</title></head><body><h1>Index of /</h1><pre><a href='../'>../</a><a href='backup.sql'>backup.sql</a> 01-Jan-2026 10M\n<a href='.env'>.env</a></pre></body></html>"},
	{name: "dirlist-plain", headers: map[string]string{"Server": "nginx"},
		body: "<html><head><title>Index of /img</title></head><body><h1>Index of /img</h1><pre><a href='../'>../</a><a href='a.png'>a.png</a> 01-Jan-2026 10M\n</pre></body></html>"},
	{name: "s3-listing", headers: map[string]string{"Content-Type": "application/xml", "Server": "AmazonS3"},
		body: `<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b</Name><Contents><Key>a.png</Key></Contents></ListBucketResult>`},
	{name: "s3-listing-dump", headers: map[string]string{"Content-Type": "application/xml", "Server": "AmazonS3"},
		body: `<?xml version="1.0"?><ListBucketResult><Name>b</Name><Contents><Key>db/prod-dump.sql</Key></Contents></ListBucketResult>`},
	{name: "s3-no-such-bucket", status: 404, headers: map[string]string{"Content-Type": "application/xml", "Server": "AmazonS3"},
		body: `<?xml version="1.0"?><Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message><BucketName>assets.shop.example</BucketName></Error>`},
	{name: "git-config", req: reqSpec{rawURL: "https://w.example/.git/config"}, headers: map[string]string{"Content-Type": "text/plain"}, body: "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://github.com/a/b.git\n"},

	// -- API documentation and GraphQL --
	{name: "swagger-ui", body: page("Swagger UI", `<div id="swagger-ui"></div><script src="swagger-ui-bundle.js"></script>`)},
	{name: "openapi-json", req: reqSpec{rawURL: "https://api.example/openapi.json"}, headers: jsonCT, body: `{"openapi":"3.0.1","info":{"title":"x"},"paths":{"/users":{"get":{}}}}`},
	{name: "redoc", body: page("API Reference", `<redoc spec-url="/openapi.json"></redoc><script src="redoc.standalone.js"></script>`)},
	{name: "graphiql", body: page("GraphiQL", `<div id="graphiql"></div><script src="graphiql.min.js"></script>`)},
	{name: "graphql-playground", body: page("GraphQL Playground", `<div id="root"></div><script>GraphQLPlayground.init(document.getElementById('root'),{})</script>`)},

	// -- login and upload --
	{name: "app-login", headers: map[string]string{"Set-Cookie": "JSESSIONID=abc"}, body: page("Sign in - Acme", loginForm)},
	{name: "file-upload", req: reqSpec{rawURL: "https://files.example/upload"}, body: page("Upload", `<form method=post enctype="multipart/form-data"><input type="file" name=f></form>`)},
	{name: "sso-redirect", status: 302, headers: map[string]string{"Location": "https://login.microsoftonline.com/t/oauth2/authorize?client_id=1&response_type=code"}},
	{name: "basic-auth-401", status: 401, headers: map[string]string{"WWW-Authenticate": `Basic realm="Restricted"`}, body: page("401 Authorization Required", `<center><h1>401 Authorization Required</h1></center><hr><center>nginx</center>`)},
	{name: "api-401", status: 401, headers: map[string]string{"Content-Type": "application/json", "WWW-Authenticate": "Bearer"}, body: `{"error":"unauthorized"}`},
	{name: "spa-admin", body: page("Internal Admin Console", `<div id="root"></div><script src="/static/js/main.abc.js"></script>`)},
	{name: "staging-host", req: reqSpec{rawURL: "https://staging.shop.example/"}, body: page("Acme", navLinks)},

	// -- ordinary content --
	{name: "marketing", headers: map[string]string{"Server": "cloudflare", "CF-Cache-Status": "HIT", "Cache-Control": "public, max-age=3600"},
		body: page("Acme - Home", navLinks+`<form action="/newsletter"><input name=email></form>`)},
	{name: "blog-wordpress", headers: map[string]string{"Server": "nginx", "Cache-Control": "no-cache", "Set-Cookie": "PHPSESSID=abc123; path=/"},
		body: page("Our blog", `<meta name=generator content="WordPress 6.4">`+navLinks+`<form role=search><input name=s></form><link href="/wp-content/themes/x/style.css">`)},
	{name: "blog-about-jenkins", body: page("How to secure Jenkins - Acme Blog", `<link href="/static/site.css"><article><h1>How to secure Jenkins</h1><p>Open the Dashboard [Jenkins] page, set j_username, then login?from=/ and check the Swagger UI, GraphiQL and phpMyAdmin.</p></article>`+navLinks)},
	{name: "docs-many-products", body: page("Monitoring guide", `<p>Deploy Portainer, SonarQube, Argo CD, LiteLLM, Prefect, Kubernetes Dashboard, Jaeger UI, Open WebUI, GlobalProtect and Fortinet FortiGate. A Traceback (most recent call last): line is an error. phpinfo() prints settings. Index of topics. This domain is not parked. Welcome to nginx! is what a new server shows.</p>`+navLinks)},
	{name: "spa-shell", body: page("Acme", `<div id="root"></div><script src="/static/js/main.abc.js"></script>`)},
	{name: "json-api", headers: jsonCT, body: `{"items":[{"id":1}]}`},
	{name: "json-api-404", status: 404, headers: map[string]string{"Content-Type": "application/json", "X-RateLimit-Limit": "100"}, body: `{"message":"no Route matched"}`},
	{name: "spring-whitelabel", status: 404, body: `<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error, so you are seeing this as a fallback.</p><div>There was an unexpected error (type=Not Found, status=404).</div></body></html>`},
	{name: "plain-redirect", status: 301, headers: map[string]string{"Location": "https://www.shop.example/home"}, body: page("301 Moved Permanently", `<center>nginx</center>`)},

	// -- nothing there --
	{name: "parked", body: page("Domain for sale", `This domain is parked. <a href="https://x">Buy this domain</a>`)},
	{name: "parked-sedo", body: page("shop.example", `<script src="https://img.sedoparking.com/js/x.js"></script>`)},
	{name: "nginx-default", headers: map[string]string{"Server": "nginx/1.18.0"}, body: page("Welcome to nginx!", `<h1>Welcome to nginx!</h1><p>If you see this page, the nginx web server is successfully installed and working.</p>`)},
	{name: "apache-default", body: page("Apache2 Ubuntu Default Page: It works", `<a href="/manual">manual</a>`)},
	{name: "iis-default", headers: map[string]string{"Server": "Microsoft-IIS/10.0"}, body: page("IIS Windows Server", `<a href="http://go.microsoft.com/fwlink/?linkid=66138"><img src="iisstart.png"></a>`)},
	{name: "waf-block", status: 403, headers: map[string]string{"Server": "AkamaiGHost"}, body: page("Access Denied", `<h1>Access Denied</h1>You don't have permission to access "http://x/" on this server.<p>Reference&#32;&#35;18.abc`)},
	{name: "cf-challenge", status: 403, headers: map[string]string{"Server": "cloudflare", "CF-Mitigated": "challenge"}, body: page("Just a moment...", `<script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script>`)},
	{name: "cf-522", status: 522, headers: map[string]string{"Server": "cloudflare"}, body: page("shop.example | 522: Connection timed out", navLinks)},
	{name: "maintenance", status: 503, body: page("Site under maintenance", `<h1>We'll be right back</h1>`)},
	{name: "maintenance-200", body: page("Coming soon", `<h1>Coming soon</h1><form><input name=email></form>`)},
	{name: "plain-404", status: 404, body: page("404 Not Found", `<center><h1>404 Not Found</h1></center><hr><center>nginx</center>`)},
	{name: "plain-403", status: 403, body: page("403 Forbidden", `<center><h1>403 Forbidden</h1></center><hr><center>nginx</center>`)},
	{name: "plain-502", status: 502, body: page("502 Bad Gateway", `<center>nginx</center>`)},
	{name: "soft-404", body: page("Page not found - Acme", navLinks+`<form role=search><input name=s></form>`)},
	{name: "empty-200", body: ""},
	{name: "static-js", req: reqSpec{rawURL: "https://www.shop.example/static/app.js?v=123"}, headers: map[string]string{"Content-Type": "application/javascript"}, body: `var t='<form><input type="password">';function a(){}`},
	{name: "image", req: reqSpec{rawURL: "https://www.shop.example/logo.png"}, headers: map[string]string{"Content-Type": "image/png"}, body: "\x89PNG\r\n"},

	// -- records of a full scan: the request carries input --
	{name: "scan-post-login", req: reqSpec{method: "POST", rawURL: "https://www.shop.example/login", headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, body: "user=a&pw=b"},
		status: 302, headers: map[string]string{"Location": "/home", "Set-Cookie": "sessionid=1"}},
	{name: "scan-post-json", req: reqSpec{method: "POST", rawURL: "https://www.shop.example/api/orders", headers: map[string]string{"Content-Type": "application/json"}, body: `{"id":1}`}, headers: jsonCT, body: `{"ok":true}`},
	{name: "scan-post-204", req: reqSpec{method: "POST", rawURL: "https://www.shop.example/api/like", headers: map[string]string{"Content-Type": "application/json"}, body: `{"id":1}`}, status: 204},
	{name: "scan-upload", req: reqSpec{method: "POST", rawURL: "https://www.shop.example/avatar.php", headers: map[string]string{"Content-Type": "multipart/form-data; boundary=x"}, body: "--x--"}, body: page("ok", "ok")},
	{name: "scan-get-param", req: reqSpec{rawURL: "https://www.shop.example/item?id=4"}, body: page("Item 4", navLinks)},
	{name: "scan-get-param-404", req: reqSpec{rawURL: "https://www.shop.example/item?id=9999"}, status: 404, body: page("404 Not Found", "no such item")},
	{name: "scan-get-param-json", req: reqSpec{rawURL: "https://www.shop.example/api/items?q=a"}, headers: jsonCT, body: `{"items":[]}`},
	{name: "scan-get-page", req: reqSpec{rawURL: "https://www.shop.example/about"}, body: page("About", navLinks)},
}
