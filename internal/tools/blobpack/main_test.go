package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vigolium/vigolium/internal/helperblob"
)

// fakeELF returns a >1 MiB linux/amd64 "executable" carrying marker.
func fakeELF(marker string) []byte {
	raw := bytes.Repeat([]byte{0x90}, 1<<20+512)
	copy(raw, []byte{0x7f, 'E', 'L', 'F', 2, 1})
	binary.LittleEndian.PutUint16(raw[18:], 0x3E)
	copy(raw[4096:], marker)
	return raw
}

func TestPackWritesPinAndIsContentAddressed(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "jstangle-linux-amd64")
	raw := fakeELF("fingerprint-123")
	if err := os.WriteFile(in, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := pack(in, in, "linux/amd64", "fingerprint-123", false); err != nil {
		t.Fatalf("pack: %v", err)
	}
	pinData, err := os.ReadFile(in + ".pin")
	if err != nil {
		t.Fatal(err)
	}
	pin, err := helperblob.ParsePin(pinData)
	if err != nil {
		t.Fatal(err)
	}
	if pin.Platform != "linux/amd64" || pin.SourceHash != "fingerprint-123" || pin.Size != int64(len(raw)) {
		t.Errorf("pin = %+v", pin)
	}
	blob, _ := os.ReadFile(in + ".zst")
	if _, err := helperblob.Install(bytes.NewReader(blob), pin, dir, "out"); err != nil {
		t.Fatalf("packed blob does not install: %v", err)
	}

	// Unchanged input: the .zst is not rewritten.
	before, _ := os.Stat(in + ".zst")
	msg, err := pack(in, in, "linux/amd64", "fingerprint-123", false)
	if err != nil || !strings.Contains(msg, "is current") {
		t.Fatalf("repack = %q, %v; want a no-op", msg, err)
	}
	after, _ := os.Stat(in + ".zst")
	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("an unchanged blob was recompressed")
	}

	// A marker the blob does not carry is not recorded.
	if _, err := pack(in, in, "linux/amd64", "other-fingerprint", false); err != nil {
		t.Fatal(err)
	}
	pinData, _ = os.ReadFile(in + ".pin")
	if strings.Contains(string(pinData), "other-fingerprint") {
		t.Error("pin records a fingerprint the blob does not contain")
	}
}

// -best repacks a blob the fast encoder packed, and the result then stays
// current with and without -best.
func TestPackBestReplacesFastBlob(t *testing.T) {
	if _, err := exec.LookPath("bun"); err != nil {
		t.Skip("bun not on PATH")
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "blob")
	if err := os.WriteFile(in, fakeELF(""), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := pack(in, in, "", "", false); err != nil {
		t.Fatal(err)
	}
	if msg, err := pack(in, in, "", "", true); err != nil || strings.Contains(msg, "is current") {
		t.Fatalf("best pack = %q, %v; want a repack", msg, err)
	}
	for _, best := range []bool{true, false} {
		if msg, err := pack(in, in, "", "", best); err != nil || !strings.Contains(msg, "is current") {
			t.Fatalf("pack(best=%v) = %q, %v; want a no-op", best, msg, err)
		}
	}
	pinData, err := os.ReadFile(in + ".pin")
	if err != nil {
		t.Fatal(err)
	}
	pin, err := helperblob.ParsePin(pinData)
	if err != nil {
		t.Fatal(err)
	}
	if pin.ZstdLevel != bestLevel {
		t.Errorf("pin level = %d, want %d", pin.ZstdLevel, bestLevel)
	}
	blob, _ := os.ReadFile(in + ".zst")
	if _, err := helperblob.Install(bytes.NewReader(blob), pin, dir, "out"); err != nil {
		t.Fatalf("best blob does not install: %v", err)
	}
}

func TestPackRefusesWrongPlatform(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "blob")
	if err := os.WriteFile(in, fakeELF(""), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := pack(in, in, "darwin/arm64", "", false); err == nil || !strings.Contains(err.Error(), "linux/amd64") {
		t.Fatalf("err = %v, want a wrong-platform refusal naming linux/amd64", err)
	}
	if _, err := os.Stat(in + ".zst"); !os.IsNotExist(err) {
		t.Error("a wrong-platform blob was packed")
	}
}

func TestRenderPinsIsValidGo(t *testing.T) {
	src, err := renderPins("bin", map[string]npmPin{
		"linux_amd64": {Pin: helperblob.Pin{SHA256: strings.Repeat("a", 64), Size: 10, Platform: "linux/amd64"}, Version: "0.1.0-linux-x64.gaaaaaaaaaaaa"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "//go:build") {
		t.Error("generated pins file is build-tagged; default builds need it")
	}
	if _, err := parser.ParseFile(token.NewFileSet(), "pins_gen.go", src, 0); err != nil {
		t.Fatalf("generated pins file does not parse: %v", err)
	}
}

func TestNPMVersionIsContentAddressedSemver(t *testing.T) {
	pin := helperblob.Pin{SHA256: "0123456789ab" + strings.Repeat("0", 52)}
	for base, want := range map[string]string{
		"0.1.21-alpha": "0.1.21-alpha-darwin-arm64.g0123456789ab",
		"v1.2.3":       "1.2.3-darwin-arm64.g0123456789ab",
		"1.2.3+build":  "1.2.3-darwin-arm64.g0123456789ab",
	} {
		got, err := npmVersion(base, npmPlatformOf("darwin", "arm64").tag, pin)
		if err != nil || got != want {
			t.Errorf("npmVersion(%q) = %q, %v; want %q", base, got, err, want)
		}
	}
	if _, err := npmVersion("latest", "linux-x64", pin); err == nil {
		t.Error("a non-semver base version was accepted")
	}
}

func TestRunPinsStagesNPMPackages(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "vigolium-audit-linux-x64")
	raw := fakeELF("")
	if err := os.WriteFile(in, raw, 0o755); err != nil {
		t.Fatal(err)
	}
	goOut := filepath.Join(dir, "pins_gen.go")
	npmDir := filepath.Join(dir, "npm")
	if err := runPins([]string{"-go-out", goOut, "-npm-dir", npmDir, "-version", "0.1.0", "linux/amd64=" + in}); err != nil {
		t.Fatalf("runPins: %v", err)
	}
	var manifest struct {
		Name     string
		Version  string
		OS       []string `json:"os"`
		CPU      []string `json:"cpu"`
		Vigolium struct{ SHA256 string }
	}
	data, err := os.ReadFile(filepath.Join(npmDir, "linux-x64", "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if manifest.Name != "@vigolium/vigolium-audit" || manifest.Vigolium.SHA256 != hex.EncodeToString(sum[:]) ||
		manifest.OS[0] != "linux" || manifest.CPU[0] != "x64" || !strings.HasPrefix(manifest.Version, "0.1.0-linux-x64.g") {
		t.Errorf("package.json = %+v", manifest)
	}
	blob, err := os.ReadFile(filepath.Join(npmDir, "linux-x64", "vigolium-audit.zst"))
	if err != nil {
		t.Fatal(err)
	}
	pin := helperblob.Pin{SHA256: manifest.Vigolium.SHA256, Size: int64(len(raw))}
	if _, err := helperblob.Install(bytes.NewReader(blob), pin, dir, "out"); err != nil {
		t.Fatalf("staged blob does not install: %v", err)
	}
	src, _ := os.ReadFile(goOut)
	if !strings.Contains(string(src), manifest.Version) {
		t.Error("pins_gen.go does not name the staged npm version")
	}

	// Re-staging unchanged input reuses the package instead of recompressing.
	zst := filepath.Join(npmDir, "linux-x64", "vigolium-audit.zst")
	before, _ := os.Stat(zst)
	if err := runPins([]string{"-go-out", goOut, "-npm-dir", npmDir, "-version", "0.1.0", "linux/amd64=" + in}); err != nil {
		t.Fatalf("runPins again: %v", err)
	}
	if after, _ := os.Stat(zst); !after.ModTime().Equal(before.ModTime()) {
		t.Error("an unchanged helper was recompressed")
	}
}
