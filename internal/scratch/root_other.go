//go:build !unix

package scratch

// rootTrusted has nothing to check without POSIX owners and modes. Windows
// gives each user a private temp directory, so the root is used as before.
func rootTrusted(string) error { return nil }
