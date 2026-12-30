# Vigolium API Reference — Agent

## Overview

The agent API provides four run modes, plus session history and status endpoints:

| Endpoint                         | CLI Equivalent              | Description                              |
|----------------------------------|-----------------------------|------------------------------------------|
| `POST /api/agent/run/query`      | `vigolium agent query`      | Single-shot prompt execution             |
| `POST /api/agent/run/autopilot`  | `vigolium agent autopilot`  | Autonomous AI-driven scanning session    |
| `POST /api/agent/run/swarm`      | `vigolium agent swarm`      | AI-guided multi-phase vulnerability swarm|
| `POST /api/agent/run/audit`      | `vigolium agent audit`      | Unified audit / piolium dispatcher        |
| `GET /api/agent/status/list`     | —                           | List runs with in-memory status          |
| `GET /api/agent/status/:id`      | —                           | Get run status by ID                     |
| `POST /api/agent/scans/:uuid/cancel` | —                       | Cancel an in-flight agent run            |
| `POST /api/agent/scans/:uuid/update` | —                       | Partially update an agent run record     |
| `GET /api/agent/sessions`        | `vigolium agent session`    | Paginated session history from DB        |
| `GET /api/agent/sessions/:id`    | —                           | Full session detail with debug fields    |
| `GET /api/agent/sessions/:id/logs`| —                          | Raw console `runtime.log` (plain text or SSE tail)|
| `GET /api/agent/sessions/:id/artifacts` | —                    | List session artifact files              |
| `GET /api/agent/sessions/:id/artifacts/*` | —                  | Read one artifact (10 MiB default cap)   |
| `POST /api/agent/chat/completions` | —                         | OpenAI-compatible chat completions       |

Agent work is admission-controlled through two concurrency pools:
`server.agent_heavy_max` (default `5`) for `autopilot`, `swarm` and `audit`, and
`server.agent_light_max` (default `10`) for `query` and chat completions. A
request waits up to `server.agent_queue_timeout` (default `30s`) when its pool
is full, then returns `429 Too Many Requests`. Heavy runs also have a
per-project cap of two in flight; a heavy run over it returns `429` at once.
The run endpoints are not registered when the server starts with `--no-agent`.

**BYOK per request.** The provider comes from `agent.olium.*` in
`vigolium-configs.yaml`, but every run endpoint also accepts one of `api_key`,
`oauth_token`, `oauth_cred_file` or `oauth_cred_json` at the top level of the
body to override it for that request. REST values are literals: the server does
not expand `$ENV` or `@path`. The audit dispatcher also accepts per-driver
`audit_auth` and `piolium_auth` objects.

**Pinning a run UUID with `scan_uuid`.** On every run endpoint, `scan_uuid`
becomes the new run's `agentic_scan_uuid` (to attach a run record another node
created). The REST endpoints apply the same rule as `vigolium agent
audit|swarm|query --scan-uuid`, before any row, slot or session directory is
touched. A `scan_uuid` that names an existing run is refused with
`409 Conflict` and error code `conflict` when that run:

- belongs to another project;
- is of another mode (for example a `swarm` UUID sent to the audit endpoint); or
- has already finished. The exception is swarm with `start_from`, which may
  re-enter a finished swarm of the same project, as `agent swarm --start-from`
  does.

A UUID nobody has used, or a still-running row of the same project and mode
(the cross-node case), is accepted. Autopilot has no resume over REST, so a
finished autopilot run is refused too.

**Source credentials.** A git `source` may carry a token
(`https://oauth2:TOKEN@github.com/...`). The token is kept in memory for the
clone only and handed to `git` through its environment. The run record's
`source_path`, its `error_message`, the session endpoints and the server log
only ever see the URL with its userinfo removed (`https://github.com/...`).

---

## POST /api/agent/run/query — Single-Shot Agent Run

Starts an AI agent run with a prompt template, file, or inline prompt. Returns `202 Accepted` (async) or an SSE stream when `stream: true`.

**Request body:**

| Field              | Type     | Required | Description                                                    |
|--------------------|----------|----------|----------------------------------------------------------------|
| `agent`            | string   | No       | Optional descriptive label persisted to the run record. Provider/model selection is server-side only (see `agent.olium.*` in `vigolium-configs.yaml`). |
| `prompt_template`  | string   | No*      | Name of a prompt template (from `~/.vigolium/prompts/`)        |
| `prompt_file`      | string   | No*      | Path to a prompt file on disk                                  |
| `prompt`           | string   | No*      | Inline prompt text                                             |
| `source`           | string   | No       | Path to source code for context                                |
| `files`            | string[] | No       | Specific files to include as context                           |
| `append`           | string   | No       | Additional text appended to the prompt                         |
| `instruction`      | string   | No       | Custom instruction appended to the prompt                      |
| `source_label`     | string   | No       | Source label for findings ingested from agent output           |
| `scan_uuid`        | string   | No       | Run UUID to use instead of a fresh one (see the overview)      |
| `project_uuid`     | string   | No       | Scope results to a project (falls back to `X-Project-UUID` header) |
| `stream`           | bool     | No       | If `true`, returns an SSE stream instead of 202 async response |
| `upload_results`   | bool     | No       | Upload the session bundle to cloud storage on completion (requires `storage` config) |

\* At least one of `prompt_template`, `prompt_file`, or `prompt` is required.

```bash
# Run with a prompt template
curl -s -X POST http://localhost:9002/api/agent/run/query \
  -H "Content-Type: application/json" \
  -d '{
    "prompt_template": "security-code-review",
    "source": "/home/user/src/my-app"
  }' | jq .

# Run with an inline prompt
curl -s -X POST http://localhost:9002/api/agent/run/query \
  -H "Content-Type: application/json" \
  -d '{
    "prompt": "Analyze the authentication flow for vulnerabilities",
    "source": "/home/user/src/my-app",
    "files": ["src/auth/login.py", "src/auth/session.py"]
  }' | jq .
```

**Response (202):**

```json
{
  "agentic_scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "status": "running",
  "message": "query run started"
}
```

---

## POST /api/agent/run/autopilot — Autonomous Scanning Session

Launches an AI agent that autonomously discovers, scans, and triages vulnerabilities using vigolium CLI commands. Native context and planning artifacts are prepared first, and then the autonomous operator session starts. A nested source audit (vigolium-audit or piolium) runs before the operator only when you ask for one.

**Request body:**

| Field              | Type     | Required | Description                                                    |
|--------------------|----------|----------|----------------------------------------------------------------|
| `prompt`           | string   | No       | Natural language scan prompt (parsed into target/source/focus when explicit fields are empty) |
| `intensity`        | string   | No       | Scan intensity preset: `"quick"`, `"balanced"` (default), or `"deep"`. Bundles `max_commands`, `timeout`, and `browser` settings (never the audit harness) |
| `target`           | string   | No*      | Target URL to scan (derived from `input` if not set)           |
| `input`            | string   | No       | Raw input (curl, raw HTTP, Burp XML, URL) — target extracted automatically |
| `agent`            | string   | No       | Optional descriptive label persisted to the run record (provider is server-side from `agent.olium.*`) |
| `source`           | string   | No       | Path to source code, git URL (with optional OAuth token), `gs://` archive, or archive file (`.zip`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`) |
| `files`            | string[] | No       | Specific files to include (relative to `source`). Auto-populated from `diff` when not set |
| `diff`             | string   | No       | Focus on changed code: GitHub PR URL (`github.com/.../pull/123`), git ref range (`main...branch`), or `HEAD~N` |
| `last_commits`     | int      | No       | Focus on last N commits (shorthand for `diff: "HEAD~N"`)       |
| `focus`            | string   | No       | Focus area hint (e.g. `"API injection"`, `"auth bypass"`)      |
| `instruction`      | string   | No       | Custom instruction appended to the prompt                      |
| `timeout`          | string   | No       | Go duration string (intensity default: quick=`1h`, balanced=`6h`, deep=`12h`) |
| `max_commands`     | int      | No       | Max CLI commands the agent can execute (intensity default: quick=`150`, balanced=`750`, deep=`3000`) |
| `browser`          | bool     | No       | Enable browser tooling for browser-based interactions          |
| `credentials`      | string   | No       | Credentials for auth preflight (e.g. `"admin/admin123"`)       |
| `credential_sets`  | object[] | No       | Multiple credential sets keyed by role/persona                 |
| `auth_required`    | bool     | No       | Require auth/session preparation before the operator starts    |
| `requires_browser` | bool     | No       | Require browser-assisted auth instead of HTTP-only preflight   |
| `browser_start_url`| string   | No       | Explicit browser/login start URL                               |
| `focus_routes`     | string[] | No       | Protected/browser-focused routes to prioritize                 |
| `dry_run`          | bool     | No       | Render the prompt without executing the agent                  |
| `stream`           | bool     | No       | If `true`, returns an SSE stream                               |
| `scan_uuid`        | string   | No       | Run UUID to use instead of a fresh one (see the overview)      |
| `project_uuid`     | string   | No       | Scope results to a project (falls back to `X-Project-UUID` header) |
| `audit_mode`      | string   | No       | Run the nested vigolium-audit harness (a claude/codex CLI before the operator; needs `source`): `"lite"` (3-phase), `"balanced"` (9-phase), `"deep"` (12-phase) or `"mock"`. Empty = off |
| `piolium`         | string   | No       | Run the nested piolium harness instead (needs `source`): `"lite"`, `"balanced"`, `"deep"`, `"longshot"`, … Empty = off; an installed piolium is never auto-selected |
| `no_audit`        | bool     | No       | Keep the audit harness off (the default; kept for older clients) |
| `audit`           | string   | No       | **DEPRECATED** — use `no_audit` + `audit_mode` instead. Legacy values: `"lite"`, `"balanced"`, `"deep"`, `"off"` |
| `no_preflight_discovery` | bool | No     | Skip the pre-flight discovery and OpenAPI/Swagger ingestion that seeds records before the operator starts |
| `no_post_halt_verify` | bool  | No       | Accept the agent's halt as final, without the follow-up discovery probe |
| `post_halt_gap_threshold` | int | No     | Minimum new routes the post-halt probe must find before the agent is re-entered (0 = default `5`) |
| `triage`           | bool     | No       | Run an AI triage pass over the findings on completion          |
| `upload_results`   | bool     | No       | Upload the session bundle to cloud storage on completion (requires `storage` config) |
| `api_key`, `oauth_token`, `oauth_cred_file`, `oauth_cred_json` | string | No | Per-request BYOK override (see the overview) |

\* At least one of `target`, `input`, `source`, `diff`, or `prompt` is required.

**Audit harness:** off by default, as with `vigolium agent autopilot` (`--audit` defaults to `off`). A `source` path or an `intensity` preset no longer starts it; set `audit_mode`, `audit` or `piolium` (or name an audit in `prompt`) to run one.

**Source resolution:** The `source` field accepts local paths, git URLs (HTTPS or SSH), git URLs with embedded OAuth tokens (`https://oauth2:TOKEN@github.com/...`), `gs://` archives, and archive files. Git repos are cloned with `--depth 1` and archives are extracted into the session directory. An embedded token is passed to `git` through its environment and is never stored: `source_path` holds the URL without its userinfo (see the overview). If the clone fails, the run carries on without source, and the agent sees only the redacted URL.

**Diff resolution:** When `diff` is set, the changed file list auto-populates `files` and the patch content is included in the agent prompt. For PR URLs without `source`, the repo is auto-cloned. GitHub PRs use the GitHub REST API directly (no `gh` CLI required). OAuth tokens embedded in the URL (`https://oauth2:TOKEN@github.com/...`) are extracted and passed as `Authorization: Bearer` header. The `GITHUB_TOKEN` env var is used as a fallback.

**Quick scan (CI/PR review)** — diff-focused, tight limits:

```bash
curl -s -X POST http://localhost:9002/api/agent/run/autopilot \
  -H "Content-Type: application/json" \
  -d '{
    "target": "http://localhost:3000",
    "source": "/home/user/src/my-app",
    "intensity": "quick",
    "diff": "https://github.com/org/repo/pull/42"
  }' | jq .
```

**Balanced scan (routine assessment)** — standard limits (`"balanced"` is the default when `intensity` is omitted):

```bash
curl -s -X POST http://localhost:9002/api/agent/run/autopilot \
  -H "Content-Type: application/json" \
  -d '{
    "target": "http://localhost:3000",
    "source": "/home/user/src/my-app",
    "focus": "authentication bypass",
    "stream": true
  }'
```

**Deep scan (thorough pentest)** — browser, extended timeout:

```bash
curl -s -X POST http://localhost:9002/api/agent/run/autopilot \
  -H "Content-Type: application/json" \
  -d '{
    "target": "http://localhost:3000",
    "source": "/home/user/src/my-app",
    "intensity": "deep",
    "instruction": "Test all API endpoints. Focus on IDOR, auth bypass, and injection.",
    "stream": true
  }'
```

**Diff-focused scan (PR review without pre-cloned source):**

```bash
curl -s -X POST http://localhost:9002/api/agent/run/autopilot \
  -H "Content-Type: application/json" \
  -d '{
    "target": "http://staging.example.com",
    "diff": "https://github.com/org/repo/pull/123",
    "audit_mode": "lite",
    "max_commands": 25,
    "timeout": "15m"
  }' | jq .
```

**Private repo with OAuth token:**

```bash
curl -s -X POST http://localhost:9002/api/agent/run/autopilot \
  -H "Content-Type: application/json" \
  -d '{
    "target": "http://localhost:3000",
    "source": "https://oauth2:ghp_token123@github.com/org/private-repo.git",
    "audit_mode": "balanced"
  }' | jq .
```

**Basic scan (no source):**

```bash
curl -s -X POST http://localhost:9002/api/agent/run/autopilot \
  -H "Content-Type: application/json" \
  -d '{
    "target": "https://example.com",
    "focus": "API injection"
  }' | jq .
```

**Response (202):**

```json
{
  "agentic_scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "status": "running",
  "message": "autopilot run started"
}
```

---

## POST /api/agent/run/swarm — AI-Guided Vulnerability Swarm

Launches an AI-guided multi-phase vulnerability swarm. The master agent analyzes inputs, selects scanner modules, generates custom JS extensions, executes scans, and triages results. The swarm phases are:

1. **Normalize** — Parse and normalize inputs (native, no AI)
2. **Auth** — Browser-based login (optional; requires enabled browser integration and `auth: true`)
3. **Source Analysis** — AI agents extract routes, auth flows, and extensions from source code *(conditional, requires source path)*
4. **Code Audit** — AI security code audit *(conditional, requires `code_audit: true`)*
5. **Discovery** — Content discovery and spidering *(conditional, requires discover flag)*
6. **Recon** — GET-only stack probe when source analysis did not supply usable facts
7. **Plan** — Master agent selects modules, quick checks, and extensions
8. **Discover re-entry** — Probe planner-referenced paths not yet tested
9. **Extension** — Validate, merge, and write JS extensions (native)
10. **Scan** — Execute native modules and extensions
11. **Replan on empty** — Supplemental business-logic pass when the first scan is empty but signal remains
12. **Triage / rescan** — Review findings and run targeted follow-ups when enabled

When inputs exceed `master_batch_size`, planning runs in bounded parallel
batches and merges the plans. Exact conditional steps evolve with the pipeline;
the response stream's phase events are authoritative for a run.

**Request body:**

*Prompt:*

| Field                  | Type     | Required | Description                                                           |
|------------------------|----------|----------|-----------------------------------------------------------------------|
| `prompt`               | string   | No       | Natural language scan prompt (parsed into structured fields when explicit fields are empty) |
| `intensity`            | string   | No       | Scan intensity preset: `"quick"`, `"balanced"` (default), or `"deep"`. Bundles `discover`, `triage`, `code_audit`, `max_iterations`, browser, concurrency, and duration settings (never the audit harness) |

*Inputs:*

| Field                  | Type     | Required | Description                                                           |
|------------------------|----------|----------|-----------------------------------------------------------------------|
| `input`                | string   | No*      | Single input (URL, curl command, raw HTTP, Burp XML, or record UUID)  |
| `inputs`               | string[] | No*      | Multiple inputs                                                       |
| `http_request_base64`  | string   | No*      | Base64-encoded raw HTTP request (ingested into DB, UUID used as input)|
| `http_response_base64` | string   | No       | Base64-encoded raw HTTP response (attached to the request above)      |
| `url`                  | string   | No       | URL hint for parsing the base64 request                               |
| `fetch_responses`      | bool     | No       | Send a request-only `http_request_base64` to its target and store the answer, as `/api/ingest-http` does. Off by default (the seed is stored request-only); only a request whose host and path are inside the project's scope is sent, and `--disable-fetch-response` refuses every send |

\* At least one of `input`, `inputs`, `http_request_base64`, `source`, `diff`, or `prompt` is required.

*Source analysis:*

| Field                  | Type     | Required | Description                                                           |
|------------------------|----------|----------|-----------------------------------------------------------------------|
| `source`               | string   | No       | Path to source code, git URL (with optional OAuth token), `gs://` archive, or archive file for route discovery. Legacy alias: `source_path` |
| `files`                | string[] | No       | Specific source files to include (relative to `source`). Auto-populated from `diff` when not set |
| `diff`                 | string   | No       | Focus on changed code: PR URL, git ref range, or `HEAD~N`            |
| `last_commits`         | int      | No       | Focus on last N commits (shorthand for `diff: "HEAD~N"`)             |
| `source_analysis_only` | bool     | No       | Run only the source analysis phase and exit                           |

*Scanning parameters:*

| Field                  | Type     | Required | Description                                                           |
|------------------------|----------|----------|-----------------------------------------------------------------------|
| `vuln_type`            | string   | No       | Vulnerability type focus (e.g. `"sqli"`, `"xss"`)                     |
| `focus`                | string   | No       | Broad focus area hint (e.g. `"API injection"`, `"auth bypass"`)       |
| `instruction`          | string   | No       | Custom instruction appended to agent prompts                          |
| `module_names`         | string[] | No       | Explicit module IDs to use                                            |
| `only_phase`           | string   | No       | Isolate a single phase                                                |
| `skip_phases`          | string[] | No       | Skip specific phases                                                  |
| `start_from`           | string   | No       | Start at a specific phase (e.g. `"plan"`, `"triage"`), marking earlier phases complete. With a `scan_uuid` of a finished swarm, re-enters that run |
| `max_iterations`       | int      | No       | Max triage→rescan rounds (intensity default: quick=`1`, balanced=`3`, deep=`5`) |
| `discover`             | bool     | No       | Run discovery+spidering before master agent planning (on in every intensity preset) |
| `code_audit`           | bool     | No       | Enable AI security code audit phase (requires `source`; intensity default: off for quick, on for balanced and deep) |
| `triage`               | bool     | No       | Enable AI triage and rescan phases (intensity default: off for quick, on for balanced and deep; `skip_phases: ["triage"]` turns them off) |
| `profile`              | string   | No       | Scanning profile name (e.g. `"light"`, `"thorough"`)                  |
| `browser`              | bool     | No       | Enable browser tooling                                                |
| `auth`                 | bool     | No       | Run the browser auth phase                                            |
| `auth_required`        | bool     | No       | Require auth/session preparation before the master agent starts       |
| `requires_browser`     | bool     | No       | Require browser-assisted auth                                         |
| `browser_start_url`    | string   | No       | Explicit browser/login start URL                                      |
| `focus_routes`         | string[] | No       | Protected/browser-focused routes to prioritize                        |
| `credentials`          | string   | No       | Credentials for auth preflight (e.g. `"admin/admin123"`)              |
| `credential_sets`      | object[] | No       | Multiple credential sets keyed by role/persona                        |

*Agent selection:*

| Field                  | Type     | Required | Description                                                           |
|------------------------|----------|----------|-----------------------------------------------------------------------|
| `agent`                | string   | No       | Optional descriptive label persisted to the run record (provider is server-side from `agent.olium.*`) |

*Concurrency tuning:*

| Field                  | Type     | Required | Description                                                           |
|------------------------|----------|----------|-----------------------------------------------------------------------|
| `batch_concurrency`    | int      | No       | Max parallel master agent batches (0 = auto, scales with CPU)         |
| `max_master_retries`   | int      | No       | Max master agent retries on parse failure (default `3`)               |
| `sa_max_concurrency`   | int      | No       | Max parallel source analysis sub-agents (default `3`)                 |
| `max_plan_records`     | int      | No       | Max records sent to plan agent (0 = intensity default: quick=`10`, balanced=`25`, deep=`50`) |
| `master_batch_size`    | int      | No       | Max records per master agent batch (0 = default `5`)                  |
| `probe_concurrency`    | int      | No       | Max parallel probe requests (0 = default `10`)                        |
| `probe_timeout`        | string   | No       | Per-request probe timeout as Go duration (0 = default `10s`)          |
| `max_probe_body`       | int      | No       | Max response body size in bytes during probing (0 = default 2MB)      |

*Output control:*

| Field                  | Type     | Required | Description                                                           |
|------------------------|----------|----------|-----------------------------------------------------------------------|
| `dry_run`              | bool     | No       | Render prompts without executing agents                               |
| `show_prompt`          | bool     | No       | Include rendered prompts in output                                    |
| `stream`               | bool     | No       | If `true`, returns an SSE stream with phase events                    |
| `timeout`              | string   | No       | Go duration string (intensity default: quick=`2h`, balanced=`12h`, deep=`24h`) |

*Project/scan scoping:*

| Field                  | Type     | Required | Description                                                           |
|------------------------|----------|----------|-----------------------------------------------------------------------|
| `project_uuid`         | string   | No       | Scope results to a project (falls back to `X-Project-UUID` header)    |
| `scan_uuid`            | string   | No       | Run UUID to use instead of a fresh one (see the overview)             |
| `audit`               | string   | No       | Run the nested vigolium-audit harness: `"lite"` (3-phase), `"balanced"` (9-phase), `"deep"` (12-phase). Empty or `"off"` = off (the default; the intensity preset never turns it on). Requires `source` |
| `piolium`              | string   | No       | Run the nested piolium harness instead. Empty = off; wins over `audit` when both are set. Requires `source` |
| `upload_results`       | bool     | No       | Upload the session bundle to cloud storage on completion              |
| `api_key`, `oauth_token`, `oauth_cred_file`, `oauth_cred_json` | string | No | Per-request BYOK override (see the overview) |

**Source resolution:** The `source` field accepts local paths, git URLs (with optional OAuth token), `gs://` archives, and archive files (`.zip`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`). The legacy `source_path` JSON key is still accepted for backward compatibility. As on autopilot, an embedded token is never stored or shown: `source_path` holds the URL without its userinfo, and a failed clone leaves the run with the redacted URL only.

**Diff resolution:** When `diff` is set, the changed file list auto-populates `files` and focuses the source analysis phase on the changed code. GitHub PRs use the GitHub REST API directly. OAuth tokens embedded in the URL or the `GITHUB_TOKEN` env var are used for authentication.

**Intensity presets:**

```bash
# Quick scan — fast CI/CD pipeline check
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com/api/users?id=1",
    "intensity": "quick"
  }' | jq .

# Deep scan — full discovery, triage, browser, extended duration
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com",
    "source": "/home/user/src/my-app",
    "intensity": "deep",
    "stream": true
  }'
```

**Basic examples:**

```bash
# Swarm a single URL
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com/api/search?q=test"
  }' | jq .

# Swarm a curl command (auto-detected)
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "curl -X POST -H '\''Content-Type: application/json'\'' -d '\''{\"user\":\"admin\",\"pass\":\"secret\"}'\'' https://example.com/api/login"
  }' | jq .

# Swarm with multiple inputs (e.g. an auth flow)
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "inputs": [
      "https://example.com/api/users",
      "https://example.com/api/products?id=1",
      "https://example.com/api/login"
    ],
    "vuln_type": "sqli",
    "focus": "API injection",
    "max_iterations": 2
  }' | jq .

# Swarm a base64-encoded HTTP request (e.g. exported from Burp Suite)
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "http_request_base64": "R0VUIC9hcGkvc2VhcmNoP3E9dGVzdCBIVFRQLzEuMQ0KSG9zdDogZXhhbXBsZS5jb20NCg0K",
    "http_response_base64": "SFRUUC8xLjEgMjAwIE9LDQpDb250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL2pzb24NCg0Key...",
    "url": "https://example.com"
  }' | jq .

# Swarm a record already stored in the database
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
  }' | jq .
```

**Diff-focused scanning:**

```bash
# Swarm focused on a GitHub PR diff (auto-fetches changed files via GitHub API)
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "http://localhost:3000",
    "source": "/home/user/src/my-app",
    "diff": "https://github.com/org/repo/pull/42"
  }' | jq .

# Swarm focused on last 5 commits
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "http://localhost:3000",
    "source": "/home/user/src/my-app",
    "last_commits": 5
  }' | jq .

# Swarm with diff on a git ref range
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "http://localhost:3000",
    "source": "/home/user/src/my-app",
    "diff": "main...feature-branch"
  }' | jq .

# Swarm with PR diff + private repo token (auto-clones, token used for GitHub API)
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "http://localhost:3000",
    "diff": "https://oauth2:ghp_token@github.com/org/private-repo/pull/7",
    "audit": "lite"
  }' | jq .
```

**Source-aware scanning:**

```bash
# Source-aware swarm — discovers routes from source code, then scans
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com",
    "source": "/home/user/src/my-app"
  }' | jq .

# Source-aware with specific files (faster, focused analysis)
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com",
    "source": "/home/user/src/my-app",
    "files": ["routes/api.js", "controllers/auth.js", "middleware/session.js"]
  }' | jq .

# Only run source analysis (no scanning) — useful for route extraction
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com",
    "source": "/home/user/src/my-app",
    "source_analysis_only": true
  }' | jq .

# Source-aware with code audit + discovery — full pipeline
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com",
    "source": "/home/user/src/my-app",
    "discover": true,
    "code_audit": true,
    "instruction": "Focus on business logic flaws in the payment flow",
    "profile": "thorough"
  }' | jq .

# Source-aware with background vigolium-audit (parallel deep code audit)
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com",
    "source": "/home/user/src/my-app",
    "discover": true,
    "audit": "lite"
  }' | jq .

# Full 12-phase vigolium-audit with comprehensive scan
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com",
    "source": "/home/user/src/my-app",
    "discover": true,
    "code_audit": true,
    "audit": "deep"
  }' | jq .
```

**Scanning control:**

```bash
# Use specific scanner modules only
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com/api/users?id=1",
    "module_names": ["sqli-error-based", "sqli-time-blind", "sqli-boolean-blind"]
  }' | jq .

# Skip specific phases (e.g. skip triage for raw scan results)
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com",
    "skip_phases": ["triage", "native-rescan"]
  }' | jq .

# Start at a specific phase (e.g. run triage directly)
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com",
    "start_from": "triage",
    "max_iterations": 1
  }' | jq .

# Run only the planning phase (isolate plan generation)
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com/api/search?q=test",
    "only_phase": "plan"
  }' | jq .

# Run with discovery+spidering before the master agent plans
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com",
    "discover": true,
    "profile": "light"
  }' | jq .
```

**Advanced configuration:**

```bash
# Concurrency tuning for large input sets (>5 records trigger batching)
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "inputs": [
      "https://example.com/api/users",
      "https://example.com/api/orders",
      "https://example.com/api/products",
      "https://example.com/api/payments",
      "https://example.com/api/auth",
      "https://example.com/api/settings",
      "https://example.com/api/files",
      "https://example.com/api/admin"
    ],
    "batch_concurrency": 4,
    "max_master_retries": 5,
    "max_iterations": 2
  }' | jq .

# Dry run — render all prompts without executing agents
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "input": "https://example.com/api/search?q=test",
    "dry_run": true,
    "show_prompt": true
  }' | jq .

# SSE streaming with project scoping
curl -N -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: proj-123" \
  -d '{
    "input": "https://example.com",
    "stream": true,
    "timeout": "30m",
    "project_uuid": "proj-123"
  }'
```

**Response (202):**

```json
{
  "agentic_scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "status": "running",
  "message": "agent swarm started"
}
```

---

## POST /api/agent/run/audit — Unified Source Audit

Runs the Vigolium Audit harness, Piolium, or both against one source tree. The
default `driver` is `auto`: run Audit when its resolved Claude/Codex CLI is
available, otherwise fall back to Piolium. A failed Audit leg is reported, not
retried on Piolium. `both` runs the two drivers sequentially under one parent
`AgenticScan` and performs a project-wide finding dedup pass afterward.

| Field | Type | Required | Description |
|---|---|---|---|
| `source` | string | Yes | Local directory, Git URL, `gs://` archive, or local `.zip`/`.tar.*` archive |
| `driver` | string | No | `auto` (default), `both`, `audit`, or `piolium` |
| `intensity` | string | No | `quick`, `balanced` (default), or `deep` |
| `mode` | string | No | One explicit mode; overrides `intensity` |
| `modes` | string[] | No | Ordered mode chain; overrides `mode` and `intensity` |
| `agent` | string | No | `claude` or `codex` for the Audit leg; ignored for Piolium-only runs |
| `target` | string | No | Optional target URL stored with the run |
| `timeout` | string | No | Go-duration override |
| `commit_depth` | int | No | Git clone depth (`0` means full history) |
| `diff` | string | No | GitHub PR URL, ref range, or `HEAD~N` focus |
| `last_commits` | int | No | Shorthand for a `HEAD~N` diff |
| `files` | string[] | No | Source files to prioritize |
| `stream` | bool | No | Return SSE; multi-driver events include a `driver` field |
| `keep_raw` | bool | No | Retain Audit draft, SAST, and workspace artifacts |
| `no_dedup` | bool | No | Skip post-pass dedup for `auto`/`both` |
| `upload_results` | bool | No | Upload the session bundle when storage is enabled |
| `project_uuid` | string | No | Project scope; falls back to `X-Project-UUID` |
| `scan_uuid` | string | No | Run UUID to use instead of a fresh one (see the overview); a finished run is never re-entered |
| `pi_provider`, `pi_model` | string | No | Pi runtime overrides for the Piolium leg |
| `plm_*` | mixed | No | Piolium scan/retry/longshot passthrough settings |
| `api_key`, `oauth_token`, `oauth_cred_file`, `oauth_cred_json` | string | No | Top-level BYOK override |
| `audit_auth`, `piolium_auth` | object | No | Per-driver BYOK overrides for `auto`/`both` |

Shared modes for multi-driver runs are `lite`, `balanced`, `deep`, `revisit`,
`confirm`, and `merge`. Driver-specific modes require `driver: "audit"` or
`driver: "piolium"`. With `modes`, each driver receives only the modes it
supports; a mode unknown to both selected drivers is rejected.

```bash
curl -s -X POST http://localhost:9002/api/agent/run/audit \
  -H 'Content-Type: application/json' \
  -d '{
    "source": "/home/user/src/my-app",
    "driver": "audit",
    "agent": "codex",
    "modes": ["deep", "confirm"],
    "keep_raw": true
  }' | jq .
```

The asynchronous response uses the same `agentic_scan_uuid`, `status`, and
`message` envelope as the other run endpoints. Follow it through
`GET /api/agent/status/:id` or session artifacts.

---

## Natural Language Prompts

The autopilot and swarm endpoints accept a `prompt` field for natural language scan requests. When `prompt` is provided and no explicit input fields are set (`target`, `input`, `source`), the prompt is parsed by an AI intent extractor that returns structured parameters.

The intent extractor recognizes: target URLs, source code paths, vulnerability focus areas, custom instructions, discovery mode, code audit mode, and audit level (`"lite"`, `"balanced"`, or `"deep"`).

**Extracted fields:**

| Intent Field   | Maps To (Autopilot) | Maps To (Swarm)  | Description                                           |
|----------------|----------------------|-------------------|-------------------------------------------------------|
| `target`       | `target`             | `input`           | Target URL                                            |
| `source_path`  | `source`             | `source`          | Filesystem path to source code                        |
| `focus`        | `focus`              | `focus`           | Vulnerability focus area                              |
| `instruction`  | `instruction`        | `instruction`     | Remaining guidance                                    |
| `discover`     | —                    | `discover`        | Inferred when both target and source are present      |
| `code_audit`   | —                    | `code_audit`      | Inferred when source-only (no target)                 |
| `audit`       | `audit_mode`        | `audit`          | `"lite"`, `"balanced"`, or `"deep"` when audit/audit agent is mentioned |

**Autopilot with natural language prompt:**

```bash
# Prompt-based autopilot — intent parser extracts target, source, and audit agent
curl -s -X POST http://localhost:9002/api/agent/run/autopilot \
  -H "Content-Type: application/json" \
  -d '{
    "prompt": "scan VAmPI source at ~/src/VAmPI on localhost:3005 with an audit agent"
  }' | jq .

# Dry run — preview extracted intent without launching a scan
curl -s -X POST http://localhost:9002/api/agent/run/autopilot \
  -H "Content-Type: application/json" \
  -d '{
    "prompt": "scan VAmPI source at ~/src/VAmPI on localhost:3005 with full audit agent",
    "dry_run": true
  }' | jq .
```

**Swarm with natural language prompt:**

```bash
# Prompt-based swarm — extracts target, source, discover, and audit agent
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "prompt": "scan source at ~/src/VAmPI on localhost:3005 with audit agent"
  }' | jq .

# Source-only prompt — triggers code audit mode
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "prompt": "audit the source code at ~/src/my-app with full audit agent"
  }' | jq .

# Dry run — verify intent extraction
curl -s -X POST http://localhost:9002/api/agent/run/swarm \
  -H "Content-Type: application/json" \
  -d '{
    "prompt": "scan source at ~/src/VAmPI on localhost:3005 with audit agent",
    "dry_run": true
  }' | jq .
```

**Dry run response (intent preview):**

```json
{
  "intent": {
    "apps": [
      {
        "target": "http://localhost:3005",
        "source_path": "~/src/VAmPI",
        "discover": true,
        "audit": "lite"
      }
    ],
    "raw": "scan source at ~/src/VAmPI on localhost:3005 with audit agent"
  }
}
```

> **Note:** Explicit fields always take precedence. If you pass both `prompt` and `target`/`input`/`source`, the prompt is ignored and explicit fields are used directly. The `audit` field from intent extraction is only applied when `audit`/`audit_mode` is not already set in the request body.

---

## SSE Streaming

All run endpoints support `"stream": true`, which returns a `text/event-stream` (Server-Sent Events) response. Each event is a JSON object on a `data:` line.

**Event types:**

| Type    | Description                                                        | Modes              |
|---------|--------------------------------------------------------------------|---------------------|
| `chunk` | Incremental text output from the agent (audit adds a `driver` field) | All               |
| `phase` | Phase transition (includes `phase` field)                          | Swarm               |
| `progress` | Structured progress update (includes a `progress` object)       | Swarm               |
| `driver_start`, `driver_end` | Bracket one driver's output                   | Audit (`auto`/`both`) |
| `done`  | Final event: `result` (query), `autopilot_result` (autopilot), or `swarm_result` (swarm) | All |
| `error` | Agent run failed; includes `error` message                         | All                 |

Closing a streamed request cancels the run so it stops spending budget; the
run is recorded as `cancelled`. Use the asynchronous form (no `stream`) for runs
that must outlive the client.

**Example SSE stream (query):**

```
data: {"type":"chunk","text":"Analyzing authentication flow..."}

data: {"type":"chunk","text":" found potential issue in session handling."}

data: {"type":"done","result":{"agent_name":"olium","findings":[...],"saved_count":3}}

```

**Example SSE stream (swarm):**

```
data: {"type":"phase","phase":"native-normalize"}

data: {"type":"phase","phase":"plan"}

data: {"type":"chunk","text":"Analyzing targets for attack strategy..."}

data: {"type":"phase","phase":"native-extension"}

data: {"type":"phase","phase":"native-scan"}

data: {"type":"phase","phase":"triage"}

data: {"type":"chunk","text":"Reviewing findings..."}

data: {"type":"done","swarm_result":{"total_findings":5,"confirmed":3,"false_positives":2,"iterations":2,"severity_counts":{"high":2,"medium":3}}}

```

---

## GET /api/agent/status/list — List Agent Runs

Returns the project's most recent agent runs (up to 100 from the database),
merged with the live status of runs executing in this server. Results are
scoped to the `X-Project-UUID` project; pass `?mode=` to filter by mode.

```bash
curl -s http://localhost:9002/api/agent/status/list | jq .
```

```json
[
  {
    "agentic_scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
    "mode": "query",
    "status": "completed",
    "agent_name": "olium",
    "template_id": "security-code-review",
    "finding_count": 3,
    "saved_count": 3,
    "completed_at": "2026-02-16T15:10:00Z"
  },
  {
    "agentic_scan_uuid": "661f9511-f3ac-52e5-b827-557766551111",
    "mode": "swarm",
    "status": "running",
    "current_phase": "native-scan",
    "phases_run": ["native-normalize", "plan", "native-extension"]
  }
]
```

---

## GET /api/agent/status/:id — Agent Run Status

Returns the status of a specific agent run. The response includes a `mode` field and mode-specific fields.

```bash
curl -s http://localhost:9002/api/agent/status/550e8400-e29b-41d4-a716-446655440000 | jq .
```

**Response fields:**

| Field              | Type     | Description                                                |
|--------------------|----------|------------------------------------------------------------|
| `agentic_scan_uuid`           | string   | Unique run identifier                                      |
| `project_uuid`     | string   | Owning project                                             |
| `mode`             | string   | Run mode: `"query"`, `"autopilot"`, `"swarm"`, `"audit"`, or `"piolium"` |
| `status`           | string   | `"running"`, `"cancelling"`, or a terminal status: `"completed"`, `"completed_with_warnings"`, `"completed_with_errors"`, `"failed"`, `"cancelled"`, `"timeout"`, `"error"` |
| `agent_name`       | string   | Agent backend used                                         |
| `template_id`      | string   | Prompt template ID (query mode)                            |
| `finding_count`    | int      | Number of findings produced                                |
| `record_count`     | int      | Number of HTTP records produced (query/autopilot)          |
| `saved_count`      | int      | Number of records saved to DB (query/autopilot)            |
| `error`            | string   | Error message (failed runs only)                           |
| `completed_at`     | string   | ISO 8601 completion timestamp                              |
| `result`           | object   | Full agent result (query/autopilot, completed runs only)   |
| `storage_url`      | string   | Cloud storage location of the uploaded session bundle      |
| `current_phase`    | string   | Currently executing phase (swarm, running only)            |
| `phases_run`       | string[] | Completed phases (swarm only)                              |
| `swarm_result`     | object   | Full swarm result (swarm, completed runs only)             |

**Query/autopilot completed run:**

```json
{
  "agentic_scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "mode": "query",
  "status": "completed",
  "agent_name": "olium",
  "template_id": "security-code-review",
  "finding_count": 3,
  "record_count": 0,
  "saved_count": 3,
  "completed_at": "2026-02-16T15:10:00Z",
  "result": {
    "agent_name": "olium",
    "template_id": "security-code-review",
    "findings": [],
    "http_records": [],
    "saved_count": 3,
    "raw_output": "..."
  }
}
```

**Swarm completed run:**

```json
{
  "agentic_scan_uuid": "772a0622-a4bd-43f6-8938-668877662222",
  "mode": "swarm",
  "status": "completed",
  "finding_count": 5,
  "completed_at": "2026-02-16T16:30:00Z",
  "phases_run": ["native-normalize", "plan", "native-extension", "native-scan", "triage"],
  "swarm_result": {
    "swarm_plan": {
      "module_tags": ["xss", "sqli"],
      "focus_areas": ["authentication", "API endpoints"]
    },
    "triage_results": [
      {
        "confirmed": [{"title": "Reflected XSS in search", "url": "/search?q=..."}],
        "false_positives": [{"title": "Potential SQLi", "reason": "parameterized query"}],
        "verdict": "done"
      }
    ],
    "total_findings": 5,
    "confirmed": 3,
    "false_positives": 2,
    "iterations": 1,
    "severity_counts": {"high": 2, "medium": 3},
    "total_records": 3,
    "duration": "2m15s"
  }
}
```

**Failed run:**

```json
{
  "agentic_scan_uuid": "661f9511-f3ac-52e5-b827-557766551111",
  "mode": "autopilot",
  "status": "failed",
  "error": "agent process exited with code 1",
  "completed_at": "2026-02-16T15:08:00Z"
}
```

---

## POST /api/agent/scans/:uuid/cancel — Cancel an Agent Run

Aborts an in-flight agent run (query, autopilot, swarm, or audit) by cancelling
its context; the run unwinds and records the terminal `cancelled` status. Only a
run in the request's project can be cancelled.

```bash
curl -s -X POST http://localhost:9002/api/agent/scans/661f9511-f3ac-52e5-b827-557766551111/cancel | jq .
```

```json
{
  "agentic_scan_uuid": "661f9511-f3ac-52e5-b827-557766551111",
  "status": "cancelling",
  "message": "cancellation requested"
}
```

A run executing in another process on the same database (such as a CLI
`vigolium agent` run) is cancelled through its database row: the endpoint
records a cancel request that run polls, and returns `202 Accepted` with
`"status": "cancel_requested"`. A UUID with no running run in the request's
project returns `404` (`run not found or already finished`).

---

## POST /api/agent/scans/:uuid/update — Update an Agent Run Record

Partially updates an agentic scan row and returns the updated row. Omitted fields
stay unchanged; `id`, `uuid`, `project_uuid`, `created_at` and `session_dir` are
ignored. This edits the record only: use `cancel` to stop a run.

```bash
curl -s -X POST http://localhost:9002/api/agent/scans/661f9511-f3ac-52e5-b827-557766551111/update \
  -H "Content-Type: application/json" \
  -d '{"status": "cancelled"}' | jq .
```

An invalid body returns `400`; a UUID outside the request's project returns `404`.

---

## GET /api/agent/sessions — List Agent Sessions

Returns a paginated list of agent sessions from the database. Unlike `/api/agent/status/list` (which includes in-memory running state), this endpoint returns persisted historical sessions with structured metadata — but without the large debug fields (`prompt_sent`, `agent_raw_output`, etc.) to keep responses lightweight.

**Query parameters:**

| Parameter | Type   | Default | Description                                      |
|-----------|--------|---------|--------------------------------------------------|
| `mode`    | string | —       | Filter by mode: `query`, `autopilot`, `swarm`, `audit`, `piolium` |
| `limit`   | int    | `50`    | Page size (max `500`)                            |
| `offset`  | int    | `0`     | Offset for pagination                            |

**Headers:**

| Header           | Description                                |
|------------------|--------------------------------------------|
| `X-Project-UUID` | Scope to a specific project (optional)     |

```bash
# List all sessions
curl -s http://localhost:9002/api/agent/sessions | jq .

# Filter by mode with pagination
curl -s "http://localhost:9002/api/agent/sessions?mode=swarm&limit=10&offset=0" | jq .
```

**Response (200):**

```json
{
  "project_uuid": "00000000-0000-0000-defa-c01001000001",
  "data": [
    {
      "uuid": "550e8400-e29b-41d4-a716-446655440000",
      "mode": "swarm",
      "status": "completed",
      "agent_name": "olium",
      "template_id": "",
      "target_url": "https://example.com",
      "input_type": "url",
      "current_phase": "triage",
      "phases_run": ["native-normalize", "plan", "native-extension", "native-scan", "triage"],
      "finding_count": 5,
      "record_count": 3,
      "saved_count": 3,
      "duration_ms": 135000,
      "started_at": "2026-02-16T15:00:00Z",
      "completed_at": "2026-02-16T15:02:15Z",
      "created_at": "2026-02-16T15:00:00Z"
    },
    {
      "uuid": "661f9511-f3ac-52e5-b827-557766551111",
      "mode": "query",
      "status": "completed",
      "agent_name": "olium",
      "template_id": "security-code-review",
      "finding_count": 3,
      "saved_count": 3,
      "duration_ms": 18500,
      "started_at": "2026-02-16T14:50:00Z",
      "completed_at": "2026-02-16T14:50:18Z",
      "created_at": "2026-02-16T14:50:00Z"
    }
  ],
  "total": 24,
  "limit": 50,
  "offset": 0,
  "has_more": false
}
```

---

## GET /api/agent/sessions/:id — Agent Session Detail

Returns the full detail of a single agent session, including the large debug fields omitted from the list endpoint: `prompt_sent`, `agent_raw_output`, `attack_plan`, `triage_result`, and `result_json`.

```bash
curl -s http://localhost:9002/api/agent/sessions/550e8400-e29b-41d4-a716-446655440000 | jq .
```

**Response fields (in addition to all list fields):**

| Field              | Type     | Description                                            |
|--------------------|----------|--------------------------------------------------------|
| `input_raw`        | string   | Raw input provided to the agent run                    |
| `module_names`     | string[] | Scanner modules used or selected                       |
| `source_path`      | string   | Source used for the run (a git URL never includes its credentials) |
| `session_id`       | string   | Session ID (for autopilot resume)                      |
| `prompt_sent`      | string   | Full prompt text sent to the agent                     |
| `agent_raw_output` | string   | Complete raw output from the agent                     |
| `attack_plan`      | string   | JSON attack plan (swarm mode)                          |
| `triage_result`    | string   | JSON triage result (swarm mode)                        |
| `result_json`      | string   | Full result object as JSON                             |
| `child_runs`       | object[] | Per-driver child runs of a multi-driver audit, in this same shape |

**Response (200):**

```json
{
  "uuid": "550e8400-e29b-41d4-a716-446655440000",
  "mode": "swarm",
  "status": "completed",
  "agent_name": "olium",
  "target_url": "https://example.com",
  "input_type": "url",
  "current_phase": "triage",
  "phases_run": ["native-normalize", "plan", "native-extension", "native-scan", "triage"],
  "finding_count": 5,
  "record_count": 3,
  "saved_count": 3,
  "duration_ms": 135000,
  "started_at": "2026-02-16T15:00:00Z",
  "completed_at": "2026-02-16T15:02:15Z",
  "created_at": "2026-02-16T15:00:00Z",
  "source_path": "/home/user/src/my-app",
  "input_raw": "https://example.com/api/search?q=test",
  "module_names": ["xss-light-url-params", "sqli-error-based"],
  "session_id": "",
  "prompt_sent": "You are a security scanning agent...",
  "agent_raw_output": "I'll analyze the target for vulnerabilities...",
  "attack_plan": "{\"module_tags\":[\"xss\",\"sqli\"],\"focus_areas\":[\"auth\"]}",
  "triage_result": "{\"confirmed\":3,\"false_positives\":2}",
  "result_json": "{...}"
}
```

**Error responses:**

| Status | Condition                |
|--------|--------------------------|
| `400`  | Missing session ID       |
| `404`  | Session not found        |
| `503`  | Database not configured  |

---

## GET /api/agent/sessions/:id/logs — Agent Session Console Logs

Returns the raw `runtime.log` file for a session — the same live console stream the CLI user sees when running `vigolium agent autopilot/swarm/query`. ANSI colors are preserved by default so browser terminal emulators (xterm.js, etc.) render it exactly like the CLI. Works while the run is in progress *and* after it finishes.

The endpoint operates in two modes, selected via the `Accept` header:

- **Plain text** (default, any Accept except `text/event-stream`): `text/plain; charset=utf-8` dump of the entire `runtime.log` at request time.
- **Server-Sent Events** (`Accept: text/event-stream`): tails the file and emits each new byte range as a `chunk` event. Exits with a `done` event when the run reaches a terminal status (`completed`, `failed`, `cancelled`, `timeout`, `error`), the client disconnects, or a 2-hour safety backstop fires.

**Query parameters:**

| Name    | Type    | Description                                                                 |
|---------|---------|-----------------------------------------------------------------------------|
| `strip` | bool    | If truthy (`1`, `true`, `yes`, `y`, `on`), strip ANSI escape sequences server-side. Default: false (preserve ANSI). |

**Examples:**

```bash
# Plain text dump (ANSI preserved — pipe into less -R or an xterm widget)
curl -s http://localhost:9002/api/agent/sessions/550e8400-.../logs

# Plain text, ANSI stripped for a clean terminal / log tool
curl -s 'http://localhost:9002/api/agent/sessions/550e8400-.../logs?strip=1'

# Live tail via SSE
curl -N -H 'Accept: text/event-stream' \
  http://localhost:9002/api/agent/sessions/550e8400-.../logs

# Live tail with stripped chunks
curl -N -H 'Accept: text/event-stream' \
  'http://localhost:9002/api/agent/sessions/550e8400-.../logs?strip=1'
```

**SSE event shape** (reuses the streaming-run `sseEvent` type):

```json
{"type":"chunk","text":"◆ Phase [source-analysis] - analyze source code...\n"}
{"type":"chunk","text":"❯ source-analysis │ routes discovered count=42\n"}
{"type":"done"}
```

On a read error the stream emits `{"type":"error","error":"..."}` and closes.

A new connection starts with the last 512 KB of the log (prefixed by `...[earlier output omitted]...`), not byte 0, so reconnecting is cheap. While the log is idle the server writes an SSE comment (`: ping`) every 15 s to detect clients that went away. If the follower hits its 2 h safety cap while the run is still going, it ends with `{"type":"reconnect"}` instead of `done`: reconnect, and treat the replayed backlog as a replacement for what you have.

**Notes:**

- The endpoint reads `runtime.log` from the session directory recorded on the DB row (`session_dir`). For rows created before that field was persisted, it falls back to `<sessions_dir>/<agentic_scan_uuid>/runtime.log`.
- All three agent modes (query, autopilot, swarm) write `runtime.log` when started via the REST API, so the endpoint works uniformly across modes.
- Structured data (findings, attack plan, triage result, final raw output blob) still lives on `GET /api/agent/sessions/:id` — this endpoint is the *unstructured* console stream only.
- Chunks never split a UTF-8 character or an ANSI escape across events, so ANSI stripping on the SSE path is exact.
- Terminal statuses: `completed`, `completed_with_warnings` (the run finished but was degraded - e.g. the audit failed to start, or the model never called a tool; the reason is in `error_message`), `completed_with_errors` (a multi-driver audit where some drivers failed), `failed`, `cancelled`, `timeout`, `error`.

**Error responses:**

| Status | Condition                                  |
|--------|--------------------------------------------|
| `400`  | Missing session ID                         |
| `404`  | Session not found, or `runtime.log` missing    |
| `500`  | Failed to read `runtime.log` from disk         |
| `503`  | Database not configured                    |

---

## GET /api/agent/sessions/:id/artifacts — List Session Artifacts

Returns a recursive list of the files in the session directory, capped at 500
entries (`truncated: true` when the cap is hit). Each entry carries `name`
(relative to `session_dir`), `size`, `modified_at` and `kind` (`log`, `json`,
`jsonl`, `markdown`, `yaml`, or `text`).

```bash
curl -s http://localhost:9002/api/agent/sessions/550e8400-.../artifacts | jq .
```

## GET /api/agent/sessions/:id/artifacts/* — Read an Artifact

Returns one artifact file; the wildcard path may be nested
(`vigolium-audit/state.json`). A path that escapes the session directory
returns `400`. Reads are capped at 10 MiB by default; `?max_bytes=N` raises the
cap up to 100 MiB. A truncated read carries `X-Artifact-Truncated: 1` and
`X-Artifact-Total-Size`.

---

## POST /api/agent/chat/completions — OpenAI-Compatible Chat Completions

Accepts an OpenAI-compatible Chat Completions request and returns an OpenAI-compatible response. This allows any OpenAI-compatible client or tool to use the in-process olium engine by changing the base URL.

The `model` field is currently ignored — every request is dispatched through the olium engine using the provider configured under `agent.olium.*` in `vigolium-configs.yaml`. The field is required by the OpenAI schema but the value is informational only.
The response echoes it back and carries no `usage` block.

The request also accepts the BYOK fields (`api_key`, `oauth_token`, `oauth_cred_file`, `oauth_cred_json`). On a `--no-auth` server, an `Authorization: Bearer <key>` header is used as `api_key`, so OpenAI SDK clients can pass a provider key.

This endpoint is **synchronous** — it blocks until the agent completes. It uses
the light-agent concurrency pool and returns `429 Too Many Requests` if no slot
opens before `server.agent_queue_timeout`.

**Request body:**

| Field      | Type   | Required | Description                                      |
|------------|--------|----------|--------------------------------------------------|
| `model`    | string | Yes      | Required by the OpenAI schema; value is informational only |
| `messages` | array  | Yes      | Array of `{role, content}` message objects       |

```bash
curl -s -X POST http://localhost:9002/api/agent/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <api-key>" \
  -d '{
    "model": "vigolium-olium",
    "messages": [
      { "role": "user", "content": "What are common JWT vulnerabilities?" }
    ]
  }' | jq .
```

**Response (200):**

```json
{
  "id": "chatcmpl-550e8400-e29b-41d4-a716-446655440000",
  "object": "chat.completion",
  "created": 1708531200,
  "model": "vigolium-olium",
  "choices": [
    {
      "index": 0,
      "message": {
        "role": "assistant",
        "content": "Common JWT vulnerabilities include..."
      },
      "finish_reason": "stop"
    }
  ]
}
```

**Using with OpenAI-compatible clients:**

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:9002/api/agent",
    api_key="<api-key>",
)
response = client.chat.completions.create(
    model="vigolium-olium",
    messages=[{"role": "user", "content": "Explain CSRF attacks"}],
)
print(response.choices[0].message.content)
```

See [Agent Mode](../agentic-scan/agent-mode.md) for full agent documentation.
