package modules

import (
	"runtime/debug"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/pkg/dedup"
	"github.com/vigolium/vigolium/pkg/httpmsg"
)

// FuzzPassiveModules shows one arbitrary request/response pair to every
// registered passive module. The scanned target controls the response, and
// ingested traffic the request. A module may find nothing; it must not panic
// or loop (the fuzz engine reports a hung input as a failure).
func FuzzPassiveModules(f *testing.F) {
	const req = "GET /a.php/b?x=1&id=%zz HTTP/1.1\r\nHost: app.example.com\r\nCookie: a=b; s=eyJhbGciOiJub25lIn0.eyJhIjoxfQ.\r\n\r\n"
	// Text whose length changes when it is lower-cased.
	grow, shrink := strings.Repeat("Ⱥ", 40), strings.Repeat("\u212a", 40)
	for _, s := range [][2]string{
		{req, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + grow + "<form action=/login><input type=password name=p><script>var api_key='AKIA" + "';eval(location.hash)</script>"},
		{req, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>" + shrink + "</title><meta http-equiv=refresh content='" + grow + "url=/x'><input name=__VIEWSTATE value=/wEP>"},
		{req, "HTTP/1.1 500 x\r\nContent-Type: application/json\r\nSet-Cookie: =;;=; Path\r\n\r\n{\"errors\":[null,{\"message\":\"" + grow + "SQL syntax\"}],\"data\":{\"__schema\":null}}"},
		{req, "HTTP/1.1 302 Found\r\nLocation: //\xff" + grow + "\r\nAccess-Control-Allow-Origin: null\r\nContent-Security-Policy: ;;script-src\r\n\r\n"},
		{req, "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: -5\r\n\r\nfetch('/api/" + grow + "');//# sourceMappingURL=data:application/json;base64,!!"},
		{"POST / HTTP/1.1\r\nHost: app.example.com\r\nCookie: a\x01b\r\nAuthorization: Bearer ..\r\nContent-Type: multipart/form-data; boundary=\r\n\r\n--\r\n", "HTTP/1.1 99999999999\r\n\r\n\x00\xff"},
		{"\r\n", ""},
	} {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	mods := DefaultRegistry.GetPassiveModules()
	f.Fuzz(func(t *testing.T, rawReq, rawResp []byte) {
		if len(rawReq)+len(rawResp) > 64<<10 {
			t.Skip()
		}
		rr := httpmsg.NewHttpRequestResponse(
			httpmsg.NewHttpRequestWithService(httpmsg.NewServiceSecure("app.example.com", 443, true), rawReq),
			httpmsg.NewHttpResponse(rawResp))
		sc := &ScanContext{DedupManager: dedup.NewManager()}
		for _, m := range mods {
			func() {
				defer func() {
					if p := recover(); p != nil {
						t.Errorf("%s panicked: %v\n%s", m.ID(), p, debug.Stack())
					}
				}()
				if !m.CanProcess(rr) {
					return
				}
				if m.ScanScopes().Has(ScanScopeRequest) {
					_, _ = m.ScanPerRequest(rr, sc)
				}
				if m.ScanScopes().Has(ScanScopeHost) {
					_, _ = m.ScanPerHost(rr, sc)
				}
			}()
		}
	})
}
