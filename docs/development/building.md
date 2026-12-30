# Building & Testing

Vigolium is a Go project (module `github.com/vigolium/vigolium`, **Go 1.27+**).
All build and test workflows go through the `Makefile` — it injects version
metadata and manages embedded assets that a bare `go build` would skip.

> **Always build with `make`.** Never run `go build` to `./vigolium` or an
> ad-hoc path: it bypasses version injection (`-ldflags`) and can leave a stale
> binary in the working tree. Use `make build` (→ `bin/vigolium`) or
> `make install` (→ `$GOPATH/bin`).

## Prerequisites

| Tool | Why |
|------|-----|
| Go 1.27+ | Language toolchain (`go-version` is pinned in `go.mod`) |
| [Bun](https://bun.sh) | Compiles the JS analysis engine embedded via `//go:embed` (`make ensure-jstangle`) |
| Docker | Only for e2e/canary tests against vulnerable apps |
| `golangci-lint` v2 | Linting (`make lint`); installed automatically by some targets |

The **jstangle** binary is generated, not committed. A fresh checkout will not
compile until it exists, so run `make ensure-jstangle` once (or just `make build`,
which depends on it transitively). The **vigolium-audit** harness binary is
managed the same way via `make ensure-audit`.

### Embedded helpers are zstd-compressed

Both helpers are embedded compressed, not raw. The staging targets run
`internal/tools/blobpack`, which writes `<blob>.zst` plus a `<blob>.pin` file
recording the sha256, size and platform of the **uncompressed** executable
(and, for jstangle, its source fingerprint). The `go:embed` directives take
those two files:

| Helper | Raw blob (staging input) | Embedded |
|---|---|---|
| jstangle | `internal/resources/deparos/jstangle/jstangle-<os>-<arch>[.exe]` | same path + `.zst` / `.pin` |
| vigolium-audit (`audit_embed` builds only) | `platform/vigolium-audit/build/dist/vigolium-audit-<os>-<x64\|arm64>` | `pkg/audit/bin/_bin/vigolium-audit.zst` / `.pin` |

- On first use the extractor decompresses into a cache directory keyed by the
  pin (`<user-cache>/jstangle/<sha12>/`, `<user-cache>/vigolium/vigolium-audit-<sha12>/`;
  under `$VIGOLIUM_STATE_DIR/cache/` when that is set), so builds embedding
  different helpers never overwrite each other's copy, and checks the result
  against the pin. A jstangle lookup also removes other builds' `<sha12>/`
  directories (and the flat `jstangle` + `checksum.txt` older builds wrote)
  that no build has used for 30 days. A mismatch is a hard error naming the
  expected and actual sha256, and nothing is installed. The pinned hash is the
  uncompressed hash, so cache keys are unchanged.
- Packing is content-addressed: re-running it on an unchanged blob only
  re-hashes it. `make build` and `make ensure-jstangle` pack the host jstangle
  helper, and `make ensure-audit` (run by `make build-full`) the host audit helper. `make pack-jstangle [JSTANGLE_TARGET=<os>-<arch>]`
  packs explicitly, and `build/scripts/stage-audit-blob.sh <goos> <goarch>`
  stages audit for one target. Both refuse a blob whose executable header is
  for another platform.
- Release staging (`ensure-jstangle-dist`) repacks jstangle at zstd level 19
  (`pack-jstangle BLOBPACK_FLAGS=-best`), about 9% smaller for roughly a minute
  per target. Development builds use the faster in-process encoder.
- The jstangle release gates still read the raw blobs (`--capabilities`, the
  fingerprint byte search). `ensure-jstangle-dist` also requires every `.pin`
  to record the current fingerprint, which is what keeps it visible to the
  npm gate in the vigolium binary now that the blob bytes are compressed.
  `ensure-jstangle-dist` first runs `make verify-jstangle` (pinned Bun from
  `platform/jstangle/.bun-version`, `tsc --noEmit`, `vitest`) and finishes
  with `make verify-jstangle-corpus` (the corpus golden against the staged
  host helper). The fingerprint covers shipped sources plus the Bun version,
  not tests.
- Never leave a raw `vigolium-audit` in `pkg/audit/bin/_bin/`. `go:embed
  all:_bin` would embed it uncompressed, and `TestEmbedCarriesOnlyCompressedBlob`
  fails if you do. `make ensure-audit` repacks a leftover one.

Compression ratios on darwin/arm64 were 3.05x for jstangle and 3.44x for
vigolium-audit, which brought `bin/vigolium` from about 310 MB to about 220 MB.
First-use decompression adds well under a second.

### vigolium-audit is downloaded from npm

Default builds (`make build`, every release archive, `go install`) do not embed
vigolium-audit. Only an audit run (`vigolium agent audit`, including
`--list-modes`, and the audit API) downloads the helper pinned for its platform,
into `<user-cache>/vigolium/vigolium-audit-<sha12>/`. Native scans, DAST,
`init`, a bare `doctor --fix` and the `anthropic-claude-sdk-bridge` provider
never download it; the bridge uses an already-downloaded helper or a
`vigolium-audit` on PATH. This saves 35-50 MB per binary.

- Each platform build is a version of `@vigolium/vigolium-audit` on npm:
  `<audit version>-<os>-<arch>.g<sha12>`, for example
  `0.1.21-alpha-darwin-arm64.gad6503043dde`. The tarball carries
  `vigolium-audit.zst`. vigolium fetches it straight from the registry, so the
  host needs no Node, and the sha suffix means a rebuilt helper never collides
  with a published version.
- `pkg/audit/bin/pins_gen.go` is generated **and committed**. It maps
  `os_arch` to the sha256, size, platform and npm version. The payload must hash
  to that pin before it is installed. The registry is https only, and redirects
  to anything else are refused.
- `make audit-npm-stage` runs `stage-audit-blob.sh --npm`, which stages
  `build/dist-npm-audit/<os>-<arch>/` from the dist blobs and rewrites
  `pins_gen.go`. `make audit-npm-publish` (needs `NPM_TOKEN`, supports
  `DRY_RUN=1`) also publishes the missing versions and reads each one back.
  Commit `pins_gen.go` afterwards.
- `make public-release` runs `make audit-npm-verify`, which
  fails if any version `pins_gen.go` names cannot be downloaded.
- `VIGOLIUM_AUDIT_NPM_REGISTRY=https://<mirror>` points the download at an npm
  mirror or proxy that serves the standard tarball layout.
  `VIGOLIUM_AUDIT_BINARY=/path/to/vigolium-audit` bypasses the helper in any
  build.
- `vigolium doctor` reports the helper's source, pinned sha256, download URL,
  cache path and whether it is installed, without downloading anything.
  A helper that has not been downloaded yet checks OK. Only
  `vigolium doctor --fix --only vigolium-audit` downloads it ahead of time.
- Offline builds: `make build-full` (`-tags audit_embed`) embeds the helper as
  before, and `make build-embedded` embeds both Chromium and the helper. The
  Docker image is built with `make build-full`.

## Build targets

```bash
make build              # → bin/vigolium (+ installs to $GOPATH/bin); injects version
make build-all          # main binary, linux/darwin/windows cross-builds
make install            # install vigolium to $GOPATH/bin
make ensure-jstangle      # build & embed the bun-compiled jstangle binaries
make ensure-audit       # stage the host vigolium-audit blob for audit_embed builds
make pack-jstangle      # zstd-pack staged jstangle blobs for go:embed (content-addressed)
make build-full         # embed vigolium-audit (offline); default builds download it from npm
make audit-npm-publish  # publish vigolium-audit helpers to npm and rewrite pins_gen.go
```

## Test tiers

```bash
make test               # all tests (auto-installs gotestsum)
make test-unit          # fast unit tests only (-short, no external deps)
make test-race          # all tests with the race detector
make test-e2e           # Docker-based e2e (-tags=e2e), in test/e2e/
make test-canary        # against DVWA / VAmPI / Juice Shop (Docker, -tags=canary)
make test-integration   # XSS benchmark tests (-tags=integration)
make test-browser-conformance  # browser crawler contracts against a real headless browser
make test-coverage      # produce coverage.out
make coverage-gate      # enforce the COVERAGE_MIN floor against coverage.out
```

Run a single test:

```bash
go test -v -run TestName ./pkg/path/to/package/...
```

Run a single tagged test:

```bash
go test -v -tags=e2e -run TestName ./test/e2e/...
```

`make test-browser-conformance` runs the `//go:build integration` tests of
`pkg/spitolas/internal/{browser,form,crawler,condition}` — launcher and
security flags, dialog and submit-guard policy, form fill outcomes and
scoping, POST-submission attribution, crawler gates, wait conditions — against
a real headless Chrome/Chromium and local `httptest` fixtures (no Docker, no
internet). The `-short` unit run never executes these files, so this target is
where those contracts are checked. It first runs `TestConformancePrecheck` and
exits non-zero with an install hint when no browser can be launched, rather
than reporting a browserless run as green. Packages run one at a time (`-p 1`)
because several cases are timing-sensitive. `make test-race` names the
race-sensitive packages in its comment. CI does not run this target yet.

Vulnerable apps for e2e/canary are managed with Docker Compose under
`test/testdata/vulnerable-apps/`:

```bash
make apps-up            # start the vulnerable app stack
make apps-down          # tear it down
```

## Lint, format, tidy

```bash
make fmt                # gofmt the tree
make lint               # golangci-lint run (the CI gate)
make tidy               # go mod tidy
make verify-generated   # check gofmt + go.mod are clean (mirrors CI)
```

Linter config lives in `.golangci.yml` (golangci-lint v2). The enabled set is
deliberately conservative and kept green so `make lint` can gate CI:
`errcheck, govet, ineffassign, staticcheck, unused, misspell, errorlint`.
`gosec` and `bodyclose` are documented as deferred — see the comments in
`.golangci.yml` before enabling them.

## CI

`.github/workflows/ci.yml` runs only when started by hand (Actions tab or
`gh workflow run ci.yml`; `-f macos=true` adds the macOS job). It runs lint, `go vet`, race-disabled unit tests with a
coverage floor (`coverage-gate`, `COVERAGE_MIN`), plus informational
`govulncheck`, SBOM (CycloneDX), and dependency-review jobs. Everything under
`platform/` is excluded from vet/test (see `GOLIST_EXCLUDE` in the Makefile and
the `grep -Ev` filter in CI).

- **Build cache.** Jobs that compile the same way share a Go build cache, named
  by `build-cache` in `.github/actions/setup-vigolium`. One job per name sets
  `save-build-cache`, which stores a new copy when CI runs on `main`. Other
  branches only read it, so run CI on `main` after a large change.
- **`pkg/cli`** has about 1,400 tests that run one at a time, so CI runs it as
  four processes with `build/scripts/test-shards.sh ./pkg/cli 4`. That works
  locally too, for example with `-race` added.
- **Canary** is split into four jobs by test name (DVWA, Juice Shop, the VAmPI
  known-issue scan, everything else), so a new test runs in the `other` job
  unless its name matches one of the first three.
- **`govulncheck`** scans a built binary (`build/scripts/vulncheck.sh`), because
  a source scan needs more memory than a GitHub runner has. Advisories that have
  no fixed version are listed with a reason in that script.

## Common gotchas

- **"package jstangle: no embedded binary"** → run `make ensure-jstangle`.
- **`pattern jstangle/jstangle-<os>-<arch>.zst: no matching files found`** → the
  raw helper exists but was never packed (a checkout from before compression,
  or a cache that restored only the raw blob). Run `make pack-jstangle` or
  `make build`.
- **Stale `./vigolium` in the repo root** → it's gitignored; delete it and use
  `make build` (→ `bin/vigolium`).
- **`platform/` is external tooling** — don't build or modify it (except the
  Next.js UI in `platform/vigolium-workbench/`).

See also: [project-structure.md](project-structure.md) and
[developing-modules.md](developing-modules.md).
