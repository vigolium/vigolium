package modkit

import (
	"crypto/sha256"
	"fmt"
	"math"

	"github.com/vigolium/vigolium/pkg/http"
	"github.com/vigolium/vigolium/pkg/httpmsg"
	"github.com/vigolium/vigolium/pkg/utils"
)

// notFoundLenTolerance is how close (relative to the not-found page's length) a
// body's length must be to count as that page.
const notFoundLenTolerance = 0.05

// NotFoundFingerprint is how a host answered a GET for a path that cannot
// exist: the hash and length of the response body. A path-probing module takes
// one before it probes and drops any probe response that Matches it — the host
// serves that same "soft 404" page for unknown paths, whatever status it sends.
//
// This is the rule the exposure modules each used to carry privately. It is
// deliberately not WildcardProbe/ConfirmNotSoft404: it follows redirects,
// ignores the status code, and matches on an identical body OR a length within
// 5 % of the not-found page.
type NotFoundFingerprint struct {
	BodyHash string // hex SHA-256 of the body
	BodyLen  int
}

// FingerprintNotFound requests pathPrefix followed by eight random characters
// (for example "/vigolium-health-404-" + random) with the observed request's
// headers and service, as a GET, and returns the fingerprint of the answer. It
// returns nil when the request cannot be built or sent; callers treat nil as
// "no fingerprint" (Matches is false), so a failed fetch never hides a finding.
func FingerprintNotFound(
	ctx *httpmsg.HttpRequestResponse,
	client *http.Requester,
	pathPrefix string,
) *NotFoundFingerprint {
	randomPath := pathPrefix + utils.RandomString(8)

	modifiedRaw, err := httpmsg.SetMethod(ctx.Request().Raw(), "GET")
	if err != nil {
		return nil
	}
	modifiedRaw, err = httpmsg.SetPath(modifiedRaw, randomPath)
	if err != nil {
		return nil
	}

	// SetMethod/SetPath produce well-formed raw, so wrap directly instead of
	// re-parsing on this hot path.
	fuzzedReq := httpmsg.NewRequestResponseRaw(modifiedRaw, ctx.Service())

	resp, _, err := client.Execute(fuzzedReq, http.Options{})
	if err != nil {
		return nil
	}
	defer resp.Close()

	body := resp.Body().String()
	return &NotFoundFingerprint{
		BodyHash: fmt.Sprintf("%x", sha256.Sum256([]byte(body))),
		BodyLen:  len(body),
	}
}

// Matches reports whether body is the host's not-found page: the same bytes,
// or — when the not-found page is not empty — a length within 5 % of it.
// A nil fingerprint matches nothing.
func (f *NotFoundFingerprint) Matches(body string) bool {
	if f == nil {
		return false
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(body))) == f.BodyHash {
		return true
	}
	if f.BodyLen > 0 {
		ratio := math.Abs(float64(len(body)-f.BodyLen)) / float64(f.BodyLen)
		if ratio < notFoundLenTolerance {
			return true
		}
	}
	return false
}
