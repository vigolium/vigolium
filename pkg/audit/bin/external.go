//go:build !audit_embed

package bin

// Default builds embed no helper. vigolium-audit is downloaded on first use
// from the npm registry (download.go): the version pinned for this platform in
// the generated pins_gen.go, verified against its sha256 and installed into the
// same sha-keyed cache an `audit_embed` build extracts to.
var helperSource source = npmSource{}
