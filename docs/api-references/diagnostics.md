# Vigolium API Reference — Diagnostics

## GET /api/diagnostics — System Readiness Check

Returns a diagnostic report checking the config file, scope rules, database connectivity and schema, agent provider readiness, native-scan dependencies, third-party tools, and directory configuration. Useful for verifying the scanner is ready to operate before starting scans.

The report is system-wide: it is not filtered by `X-Project-UUID`. The endpoint
is poll-safe: it never launches a browser, never contacts the OAST server and
never downloads the vigolium-audit helper.

**Auth:** Viewer (requires Bearer token)

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:9002/api/diagnostics | jq .
```

```json
{
  "status": "ready",
  "timestamp": "2026-07-14T23:46:20+08:00",
  "config": {
    "status": "ok",
    "message": "~/.vigolium/vigolium-configs.yaml"
  },
  "database": {
    "status": "ok",
    "message": "driver=sqlite, schema=ok"
  },
  "scope": {
    "status": "ok",
    "message": "scope rules valid"
  },
  "oast": {
    "status": "ok",
    "message": "interactsh server oast.pro (not probed)"
  },
  "initialized": {
    "status": "ok",
    "message": "path=~/.vigolium/initialized, version=v0.6.0, initialized 3d ago"
  },
  "queue": {
    "status": "ok",
    "message": "depth=0"
  },
  "agent": {
    "status": "ok",
    "name": "olium",
    "protocol": "openai-codex-oauth"
  },
  "browser": {
    "status": "ok",
    "message": "/opt/homebrew/bin/agent-browser"
  },
  "embedded_binaries": {
    "jstangle": { "status": "ok", "message": "protocol=v2, source=3f9c2a1b, capabilities=8, probe=ok" },
    "vigolium-audit": { "status": "ok", "message": "runtime=darwin/arm64, list=ok" }
  },
  "audit": {
    "status": "ok",
    "message": "mode=balanced, runtime=darwin/arm64, list=ok"
  },
  "piolium": {
    "status": "ok",
    "message": "pi + piolium extension loaded"
  },
  "tools": {
    "chromium": {
      "status": "ok",
      "path": "/opt/homebrew/bin/chromium"
    },
    "agent-browser": { "status": "ok", "path": "/opt/homebrew/bin/agent-browser" },
    "bun": { "status": "ok", "path": "/opt/homebrew/bin/bun" },
    "claude": { "status": "ok", "path": "/usr/local/bin/claude" },
    "codex": { "status": "ok", "path": "/usr/local/bin/codex" },
    "npm": { "status": "ok", "path": "/opt/homebrew/bin/npm" },
    "pi": { "status": "ok", "path": "/usr/local/bin/pi" }
  },
  "templates_dir": {
    "status": "ok",
    "message": "path=~/.vigolium/prompts, templates=29"
  },
  "sessions_dir": {
    "status": "ok",
    "message": "path=~/.vigolium/agent-sessions, writable=true"
  },
  "nuclei_templates": {
    "status": "ok",
    "message": "path=~/nuclei-templates"
  }
}
```

`audit` is omitted when `agent.audit` is disabled, and `piolium` when its
probe did not run. `queue` appears only on the server. `details` and `tip`
arrays/strings provide diagnostic evidence and remediation guidance when
available.

The `embedded_binaries["vigolium-audit"]` entry reports the vigolium-audit
helper, which default builds download from npm on the first `vigolium agent
audit` run rather than embed. Before that download it is `ok` with the message
"vigolium-audit helper downloads on the first `vigolium agent audit` run";
`vigolium doctor --fix --only vigolium-audit` prefetches it. A failed download
is `error`.

An `openai-compatible` or `anthropic-compatible` agent provider is configured
but not contacted: `agent` is `ok` with `"unverified": true`, the `endpoint`
it would reach, and a tip to run `vigolium doctor --for agent`.

### Top-Level Status

| Value | Meaning |
|---|---|
| `ready` | No check below changes the verdict |
| `degraded` | The config file could not be loaded, a scope rule has an error, a native-scan dependency (`nuclei_templates`, `tools.chromium`, `embedded_binaries.jstangle`) is not ok, the agent, `sessions_dir` or `templates_dir` check is not ok, the agent browser is enabled but missing, or the queue reports errors |
| `not_ready` | The database check failed: it could not open or ping the store, or the schema is too new or outdated for this binary |

These never change the verdict: scope warnings, `oast`, `initialized`, the
`audit`, `vigolium-audit` and `piolium` checks, a browser disabled in config,
and every `tools.*` row except `chromium`.

### Check Statuses

Each individual check returns one of: `ok`, `warning`, `error`.

### Checks Performed

| Check | Verdict effect | Description |
|---|---|---|
| `config` | `degraded` on error | Reports the config file read; an unreadable file means every other check reflects built-in defaults |
| `scope` | `degraded` on error | Runs the shared scope validator (`vigolium config validate`); errors make the verdict `degraded`, warnings do not |
| `database` | `not_ready` on error | Pings the database with a 2s timeout and checks the schema version (`schema_too_new` / `schema_outdated` name the remedy) |
| `initialized` | None | Reports the first-run initialization marker and version |
| `oast` | None | OAST callback readiness. A fixed `oast_url` is ok; interactsh is resolved and TLS-connected (3s, no registration) only by the CLI doctor; the server endpoint never probes the network |
| `agent` | `degraded` if not ok | Resolves the configured olium provider and confirms credentials are available |
| `queue` | `degraded` if not ok | Server only: reports queue depth and enqueue/dequeue error counts |
| `browser` | `degraded` on error | Checks the `agent-browser` binary when `agent.browser` is enabled; disabled is a warning |
| `embedded_binaries.jstangle` | `degraded` if not ok | Extracts and probes the embedded JSTangle helper |
| `embedded_binaries.vigolium-audit` | None | Reports the vigolium-audit helper: cached and answering `list`, overridden by `VIGOLIUM_AUDIT_BINARY`, embedded (`audit_embed` builds), or not yet downloaded |
| `audit` / `piolium` | None | Checks the configured Audit mode and helper, and the Piolium extension |
| `tools.chromium` | `degraded` if not ok | Resolves Chromium (or a cached Chrome for Testing) |
| `tools.*` (others) | None | Resolves agent-browser, Bun, Claude, Codex, npm and Pi on PATH |
| `templates_dir` | `degraded` if not ok | Verifies prompt templates directory exists and contains `.md` files |
| `sessions_dir` | `degraded` if not ok | Verifies agent sessions directory exists and is writable |
| `nuclei_templates` | `degraded` if not ok | Verifies the configured Nuclei template directory |

### CLI Equivalent

The same checks are available via the CLI without a running server:

```bash
# Colored console output
vigolium doctor

# JSON output
vigolium doctor --json
```

The CLI version omits the `queue` check since the queue is only available when
the server is running. It adds a `skill` check (the coding-agent skill install),
smoke-launches the resolved Chromium, and resolves and TLS-connects to the
interactsh server; the server endpoint does none of these. `vigolium doctor
--only <check>` runs a subset, and `-j` lists the checks as flat rows.

`vigolium doctor` exits 1 with `error.code: not_ready` when the verdict is
`not_ready`, and with `--strict` also when it is `degraded`. The report is
written to stdout first either way.
