// Command blobpack zstd-compresses a Bun-compiled helper executable for
// embedding and writes its pin file. It is run by the Makefile staging targets
// and build/scripts/stage-audit-blob.sh, never at runtime.
//
//	go run ./internal/tools/blobpack -in RAW [-out BASE] [-platform os/arch] [-marker HASH] [-best]
//
// writes BASE.zst and BASE.pin (BASE defaults to RAW). The pin records the
// sha256 and size of the uncompressed executable (see internal/helperblob).
// Packing is content-addressed: when BASE.pin already pins RAW's hash and
// BASE.zst exists, nothing is rewritten, so the target is cheap to call before
// every build.
//
// -best compresses at zstd level 19 through Bun (the in-process encoder tops
// out around level 11). It is about 9% smaller but takes about a minute per
// helper, so only the release staging target asks for it. A blob packed that
// way stays current for later calls without -best.
//
//	go run ./internal/tools/blobpack pins -go-out FILE -npm-dir DIR -version V os/arch=RAW...
//
// stages one npm package per platform under DIR/<os>-<arch>/ (version
// <V>-<os>-<arch>.g<sha12>, carrying the zstd-compressed helper) and generates
// the committed pins_gen.go table that default builds download from.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"go/format"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/vigolium/vigolium/internal/atomicfile"
	"github.com/vigolium/vigolium/internal/helperblob"
	"golang.org/x/mod/semver"
)

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "pins" {
		err = runPins(os.Args[2:])
	} else {
		err = runPack(os.Args[1:])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[blobpack] %v\n", err)
		os.Exit(1)
	}
}

func runPack(args []string) error {
	fs := flag.NewFlagSet("blobpack", flag.ContinueOnError)
	in := fs.String("in", "", "raw helper executable to pack (required)")
	out := fs.String("out", "", "output base path; writes BASE.zst and BASE.pin (default: -in)")
	platform := fs.String("platform", "", "assert the executable targets this os/arch (e.g. linux/amd64)")
	marker := fs.String("marker", "", "source fingerprint to record in the pin when the executable contains it verbatim")
	best := fs.Bool("best", false, "compress at the release level (slow; needs bun on PATH)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" {
		return fmt.Errorf("-in is required")
	}
	base := *out
	if base == "" {
		base = *in
	}
	res, err := pack(*in, base, *platform, *marker, *best)
	if err != nil {
		return err
	}
	fmt.Println(res)
	return nil
}

// pack writes base.zst and base.pin for the executable at in and returns a
// one-line summary. best selects the release compression level.
func pack(in, base, wantPlatform, marker string, best bool) (string, error) {
	raw, err := os.ReadFile(in)
	if err != nil {
		return "", err
	}
	pin, err := describe(raw, wantPlatform, marker)
	if err != nil {
		return "", fmt.Errorf("%s: %w", in, err)
	}
	pinPath, zstPath := base+".pin", base+".zst"

	if old, err := os.ReadFile(pinPath); err == nil {
		if prev, perr := helperblob.ParsePin(old); perr == nil && prev.SHA256 == pin.SHA256 && prev.Size == pin.Size && (!best || prev.ZstdLevel == bestLevel) {
			if st, serr := os.Stat(zstPath); serr == nil && st.Size() > 0 {
				pin.ZstdLevel = prev.ZstdLevel
				newPin, err := pin.Marshal()
				if err != nil {
					return "", err
				}
				if !bytes.Equal(old, newPin) {
					if err := writeAtomic(pinPath, newPin); err != nil {
						return "", err
					}
				}
				return fmt.Sprintf("[blobpack] %s is current (sha256 %s, %s)", filepath.Base(zstPath), pin.Short(), ratio(pin.Size, st.Size())), nil
			}
		}
	}

	// Drop the old pin first: if packing dies half way, the build then fails
	// on a missing pin instead of embedding a new .zst under an old pin.
	_ = os.Remove(pinPath)
	var buf bytes.Buffer
	if best {
		pin.ZstdLevel = bestLevel
		err = compressBest(&buf, in)
	} else {
		err = helperblob.Compress(&buf, bytes.NewReader(raw))
	}
	if err != nil {
		return "", fmt.Errorf("compress %s: %w", in, err)
	}
	newPin, err := pin.Marshal()
	if err != nil {
		return "", err
	}
	// Round-trip before anything is written: the runtime would refuse a
	// mismatching blob anyway, but here the failure names the build step.
	sum, n, err := helperblob.Decompress(io.Discard, bytes.NewReader(buf.Bytes()), pin.Size)
	if err != nil {
		return "", fmt.Errorf("round-trip check failed for %s: %w", in, err)
	}
	if sum != pin.SHA256 || n != pin.Size {
		return "", fmt.Errorf("round-trip check failed for %s: got sha256 %s (%d bytes)", in, sum, n)
	}
	if err := writeAtomic(zstPath, buf.Bytes()); err != nil {
		return "", err
	}
	if err := writeAtomic(pinPath, newPin); err != nil {
		return "", err
	}
	return fmt.Sprintf("[blobpack] packed %s -> %s (sha256 %s, %s)", filepath.Base(in), zstPath, pin.Short(), ratio(pin.Size, int64(buf.Len()))), nil
}

// bestLevel is the zstd level of -best. Level 19 keeps the decoder window at
// 8 MiB; the higher levels save about 2% more but need 128 MiB to unpack.
const bestLevel = 19

const bestScript = `const [src, level] = process.argv.slice(-2);
await Bun.write(Bun.stdout, Bun.zstdCompressSync(await Bun.file(src).bytes(), { level: Number(level) }));`

// compressBest writes the file at in to dst as one zstd frame at bestLevel.
// Bun is already required to build the helpers and carries the reference zstd
// encoder, so this adds no build dependency.
func compressBest(dst io.Writer, in string) error {
	abs, err := filepath.Abs(in)
	if err != nil {
		return err
	}
	cmd := exec.Command("bun", "-e", bestScript, abs, fmt.Sprint(bestLevel))
	cmd.Stdout = dst
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("bun zstd (level %d): %w", bestLevel, err)
	}
	return nil
}

// describe builds the pin for raw, enforcing the platform assertion and
// recording marker only when raw carries it.
func describe(raw []byte, wantPlatform, marker string) (helperblob.Pin, error) {
	if len(raw) < 1<<20 {
		return helperblob.Pin{}, fmt.Errorf("only %d bytes; not a real helper executable (stub or LFS pointer?)", len(raw))
	}
	sum := sha256.Sum256(raw)
	pin := helperblob.Pin{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(raw))}
	goos, goarch, ok := helperblob.DetectPlatform(raw)
	if ok && goarch != "" {
		pin.Platform = goos + "/" + goarch
	}
	if wantPlatform != "" && pin.Platform != wantPlatform {
		got := pin.Platform
		if got == "" {
			got = "an unrecognised format"
		}
		return helperblob.Pin{}, fmt.Errorf("built for %s, expected %s: refusing to stage a wrong-platform helper", got, wantPlatform)
	}
	if marker != "" {
		if bytes.Contains(raw, []byte(marker)) {
			pin.SourceHash = marker
		} else {
			fmt.Fprintf(os.Stderr, "[blobpack] warning: executable does not contain source fingerprint %s; pin records none\n", marker)
		}
	}
	return pin, nil
}

// npmName is the npm package carrying the helpers; pkg/audit/bin.NPMPackage
// must match.
const npmName = "@vigolium/vigolium-audit"

func runPins(args []string) error {
	fs := flag.NewFlagSet("blobpack pins", flag.ContinueOnError)
	goOut := fs.String("go-out", "", "path of the generated Go pins file (required)")
	pkg := fs.String("package", "bin", "package name for the generated file")
	npmDir := fs.String("npm-dir", "", "directory to stage one npm package per platform into (required)")
	baseVersion := fs.String("version", "", "helper version the npm versions are derived from (required)")
	license := fs.String("license", "", "LICENSE file to ship in each npm package")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *goOut == "" || *npmDir == "" || *baseVersion == "" || fs.NArg() == 0 {
		return fmt.Errorf("usage: blobpack pins -go-out FILE -npm-dir DIR -version V os/arch=RAW [os/arch=RAW]")
	}
	var licenseData []byte
	if *license != "" {
		data, err := os.ReadFile(*license)
		if err != nil {
			return err
		}
		licenseData = data
	}
	pins := map[string]npmPin{}
	for _, arg := range fs.Args() {
		platform, path, ok := strings.Cut(arg, "=")
		if !ok {
			return fmt.Errorf("argument %q is not os/arch=PATH", arg)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		pin, err := describe(raw, platform, "")
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		goos, goarch, _ := strings.Cut(platform, "/")
		plat := npmPlatformOf(goos, goarch)
		version, err := npmVersion(*baseVersion, plat.tag, pin)
		if err != nil {
			return err
		}
		pins[goos+"_"+goarch] = npmPin{Pin: pin, Version: version}
		dir := filepath.Join(*npmDir, plat.tag)
		// The version names the bytes, so a package already staged at it is
		// current: skip the (slow, max-level) recompression.
		if stagedVersion(dir) == version {
			fmt.Printf("[blobpack] npm %s@%s is current\n", npmName, version)
			continue
		}
		var buf bytes.Buffer
		if err := helperblob.Compress(&buf, bytes.NewReader(raw)); err != nil {
			return err
		}
		if err := stageNPMPackage(dir, version, plat, pin, buf.Bytes(), licenseData); err != nil {
			return err
		}
		fmt.Printf("[blobpack] npm %s@%s (%s)\n", npmName, version, ratio(pin.Size, int64(buf.Len())))
	}
	src, err := renderPins(*pkg, pins)
	if err != nil {
		return err
	}
	if err := writeAtomic(*goOut, src); err != nil {
		return err
	}
	fmt.Printf("[blobpack] wrote %s (%d platforms)\n", *goOut, len(pins))
	return nil
}

// stagedVersion is the version of a fully staged package in dir, or "".
func stagedVersion(dir string) string {
	if st, err := os.Stat(filepath.Join(dir, "vigolium-audit.zst")); err != nil || st.Size() == 0 {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(dir, "package.json"))
	if err != nil {
		return ""
	}
	var m struct{ Version string }
	if json.Unmarshal(data, &m) != nil {
		return ""
	}
	return m.Version
}

type npmPin struct {
	helperblob.Pin
	Version string
}

// npmPlatform names a Go platform the way the @vigolium npm packages do
// (build/npm/build.mjs PLATFORMS): tag linux-x64, os win32, cpu x64.
type npmPlatform struct {
	goos, goarch, tag, os, cpu string
}

func npmPlatformOf(goos, goarch string) npmPlatform {
	cpu := goarch
	if cpu == "amd64" {
		cpu = "x64"
	}
	os := goos
	if os == "windows" {
		os = "win32"
	}
	return npmPlatform{goos: goos, goarch: goarch, tag: goos + "-" + cpu, os: os, cpu: cpu}
}

// npmVersion is the content-addressed npm version of one platform build:
// <base>-<tag>.g<sha12>. The sha suffix makes a version name exactly one
// executable, so a rebuilt helper always gets a new version and npm's refusal
// to republish a version can never strand a pin. The "g" keeps the identifier
// alphanumeric (an all-digit identifier with a leading zero is invalid semver).
func npmVersion(base, tag string, pin helperblob.Pin) (string, error) {
	base, _, _ = strings.Cut(strings.TrimPrefix(base, "v"), "+")
	v := base + "-" + tag + ".g" + pin.Short()
	if !semver.IsValid("v" + v) {
		return "", fmt.Errorf("npm version %q derived from %q is not valid semver", v, base)
	}
	return v, nil
}

// stageNPMPackage writes one platform package: package.json, the
// zstd-compressed helper and the license. vigolium fetches the tarball straight
// from the registry and verifies the helper against its compiled-in pin, so
// the package needs no install scripts and no Node runtime.
func stageNPMPackage(dir, version string, plat npmPlatform, pin helperblob.Pin, blob, license []byte) error {
	manifest := map[string]any{
		"name":        npmName,
		"version":     version,
		"description": fmt.Sprintf("Prebuilt vigolium-audit helper for %s/%s, downloaded on demand by vigolium", plat.goos, plat.goarch),
		"license":     "MIT",
		"homepage":    "https://vigolium.com",
		"repository":  map[string]string{"type": "git", "url": "git+https://github.com/vigolium/vigolium-audit.git"},
		"os":          []string{plat.os},
		"cpu":         []string{plat.cpu},
		"files":       []string{"vigolium-audit.zst"},
		"vigolium":    map[string]any{"sha256": pin.SHA256, "size": pin.Size, "platform": pin.Platform, "compression": "zstd"},
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	readme := fmt.Sprintf("# %s %s\n\nThe prebuilt vigolium-audit helper for %s/%s, zstd-compressed. vigolium downloads\nthis package on first use and verifies the helper against the sha256 pinned in\nits own binary (%s). It is not meant to be installed directly.\n", npmName, version, plat.goos, plat.goarch, pin.SHA256)
	files := map[string][]byte{
		"package.json":       append(data, '\n'),
		"vigolium-audit.zst": blob,
		"README.md":          []byte(readme),
	}
	if license != nil {
		files["LICENSE"] = license
	}
	for f, b := range files {
		if err := writeAtomic(filepath.Join(dir, f), b); err != nil {
			return err
		}
	}
	return nil
}

// renderPins renders the generated, committed pins table that tells default
// builds which npm version carries each platform's helper.
func renderPins(pkg string, pins map[string]npmPin) ([]byte, error) {
	keys := slices.Sorted(maps.Keys(pins))
	var b strings.Builder
	fmt.Fprintf(&b, "// Code generated by internal/tools/blobpack (make audit-npm-publish); DO NOT EDIT.\n\npackage %s\n\n", pkg)
	b.WriteString("import \"github.com/vigolium/vigolium/internal/helperblob\"\n\n")
	b.WriteString("func init() {\n\tnpmPins = map[string]npmPin{\n")
	for _, k := range keys {
		p := pins[k]
		fmt.Fprintf(&b, "\t\t%q: {Pin: helperblob.Pin{SHA256: %q, Size: %d, Platform: %q}, Version: %q},\n", k, p.SHA256, p.Size, p.Platform, p.Version)
	}
	b.WriteString("\t}\n}\n")
	return format.Source([]byte(b.String()))
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return atomicfile.WriteBytes(path, data)
}

func ratio(raw, packed int64) string {
	if packed <= 0 {
		return "n/a"
	}
	return fmt.Sprintf("%d -> %d bytes, %.2fx", raw, packed, float64(raw)/float64(packed))
}
