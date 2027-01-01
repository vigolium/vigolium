package cli

import (
	"bytes"
	"crypto/md5" //nolint:gosec // identity label other tools print, not a security primitive
	"crypto/sha256"
	"encoding/hex"
)

// bodyHashes is a response body's digests under httpx's `hash` keys, for
// matching a page across hosts and tools. The stored response_hash does not
// serve for that: it covers the header block too, Date included, so the same
// page hashes differently on every fetch. response_norm_hash does compare pages
// within vigolium, but no other tool computes it.
type bodyHashes struct {
	BodyMD5    string `json:"body_md5"`
	BodySHA256 string `json:"body_sha256"`
}

func newBodyHashes(body []byte) bodyHashes {
	m, s := md5.Sum(body), sha256.Sum256(body) //nolint:gosec // see the import
	return bodyHashes{BodyMD5: hex.EncodeToString(m[:]), BodySHA256: hex.EncodeToString(s[:])}
}

// bodyLines counts a body's lines, a last one without a line end included.
func bodyLines(body []byte) int {
	if len(body) == 0 {
		return 0
	}
	return bytes.Count(body, []byte("\n")) + 1
}
