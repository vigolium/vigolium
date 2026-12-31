# Vigolium API Reference — Scan

## Project Scoping

All scan endpoints support multi-tenancy via the `X-Project-UUID` header. When provided, scans are created and queried within the specified project. Responses include the `project_uuid` field to confirm the project context.

```bash
# Scope a request to a specific project
curl -s -X POST http://localhost:9002/api/scans/run \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d '{}' | jq .
```

If the header is omitted, the default project is used.

---

## Single-Target Scans

### POST /api/scan-url — Scan a URL

Starts an asynchronous scan of a single URL. Equivalent to the CLI `scan-url` command. Returns `202 Accepted` immediately with a scan ID.

**Request body:**

| Field       | Type              | Required | Description                               |
|-------------|-------------------|----------|-------------------------------------------|
| `url`       | string            | Yes      | Target URL to scan                        |
| `method`    | string            | No       | HTTP method (default: `GET`)              |
| `body`      | string            | No       | Request body                              |
| `headers`   | map[string]string | No       | Custom request headers                    |
| `modules`   | string            | No       | Comma-separated module IDs to run         |
| `no_passive`| bool              | No       | Skip passive modules                      |

```bash
# Simple GET scan
curl -s -X POST http://localhost:9002/api/scan-url \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d '{
    "url": "https://example.com/api/users?id=1"
  }' | jq .

# POST with body and specific modules
curl -s -X POST http://localhost:9002/api/scan-url \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d '{
    "url": "https://example.com/api/login",
    "method": "POST",
    "body": "{\"user\":\"admin\",\"pass\":\"test\"}",
    "headers": {
      "Content-Type": "application/json"
    },
    "modules": "xss-light-url-params,sqli-error-based"
  }' | jq .
```

**Response (202):**

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "status": "running",
  "message": "scan-url started for https://example.com/api/users?id=1"
}
```

---

### POST /api/scan-request — Scan a Raw HTTP Request

Starts an asynchronous scan from a base64-encoded raw HTTP request, optionally paired with a base64-encoded raw HTTP response (Burp-style). Equivalent to the CLI `scan-request` command. Returns `202 Accepted` immediately with a scan ID.

**Request body:**

| Field                  | Type   | Required | Description                                                                                           |
|------------------------|--------|----------|-------------------------------------------------------------------------------------------------------|
| `http_request_base64`  | string | Yes*     | Base64-encoded raw HTTP request (preferred field name)                                                |
| `raw_request`          | string | Yes*     | Alias for `http_request_base64` (accepted for backward compatibility)                                 |
| `http_response_base64` | string | No       | Base64-encoded raw HTTP response — when provided, it's attached to the request for passive analysis instead of re-fetching |
| `raw_response`         | string | No       | Alias for `http_response_base64` (accepted for backward compatibility)                                |
| `target_url`           | string | No       | Override target URL (scheme://host) for the request                                                   |
| `modules`              | string | No       | Comma-separated module IDs to run                                                                     |
| `no_passive`           | bool   | No       | Skip passive modules                                                                                  |
| `no_scheme_probe`      | bool   | No       | Keep the inferred `https` default instead of probing the target (CLI `--no-scheme-probe`)             |

> \* Exactly one of `http_request_base64` or `raw_request` is required. If both are set, `http_request_base64` wins. The same precedence applies to `http_response_base64` / `raw_response`.

> **Scheme resolution:** without `target_url` the request line carries no scheme, so it is settled the way `vigolium scan-request` settles it: an absolute-form request line, a `Host` on `:80`/`:443`, or a same-origin `Origin`/`Referer` decide; otherwise the target is probed (TCP connect, plus a TLS handshake on an explicit non-standard port) instead of assuming `https`, so a plain-http service on `:8080` is scanned over `http://`. Scope is checked first, so a refused target is never contacted. The response's `target` is the URL that will be sent and `scheme_source` says what decided it (`explicit`, `port`, `origin`, `referer`, `probe` or `default`).

> **Paired response behavior:** When `http_response_base64` is provided, passive modules analyze the supplied response directly (no extra traffic sent). Active modules still send their own probe requests — that's the nature of active scanning — but the supplied response is used for baseline passive analysis. When omitted, the scanner fetches the response itself before scanning.

```bash
# Request-only scan (scanner fetches the response)
REQ_B64=$(printf 'POST /api/login HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{"user":"admin"}' | base64)

curl -s -X POST http://localhost:9002/api/scan-request \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d "{
    \"http_request_base64\": \"$REQ_B64\",
    \"target_url\": \"https://example.com\"
  }" | jq .

# Burp-style paired request + response
REQ_B64=$(base64 -i request.txt)
RESP_B64=$(base64 -i response.txt)

curl -s -X POST http://localhost:9002/api/scan-request \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d "{
    \"http_request_base64\": \"$REQ_B64\",
    \"http_response_base64\": \"$RESP_B64\",
    \"target_url\": \"https://example.com\",
    \"modules\": \"all\"
  }" | jq .

# Legacy alias — still works
curl -s -X POST http://localhost:9002/api/scan-request \
  -H "Content-Type: application/json" \
  -d "{
    \"raw_request\": \"$REQ_B64\",
    \"raw_response\": \"$RESP_B64\"
  }" | jq .
```

**Response (202):**

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "661f9511-f3ac-52e5-b827-557766551111",
  "status": "running",
  "message": "scan-request started for https://example.com/api/login",
  "target": "https://example.com/api/login",
  "scheme_source": "explicit"
}
```

**Error responses (both endpoints):**

| Code | Condition                                                      |
|------|----------------------------------------------------------------|
| 400  | Missing required fields, invalid base64, or unparseable request |
| 422  | The server's configured scope refuses the target. `details` is `no_targets_in_scope` and `error` names the rule (e.g. `scope.host.include`); no scan row is created and nothing is sent |
| 503  | Too many concurrent single-request scans; retry shortly          |

Use `GET /api/scan/status` to check the progress of the scan.

---

## Scan Management

### POST /api/scans/run — Run Target Scan

Triggers a background scan against target URLs. Equivalent to `vigolium scan -t <url>`. At least one target URL is required — use `POST /api/scan-all-records` to scan existing DB records.

Returns `202 Accepted` on success, `200 OK` for dry runs, or `409 Conflict`
if the project already has a scan running.

**Request body:**

| Field                  | Type              | Required | Description                                                                 |
|------------------------|-------------------|----------|-----------------------------------------------------------------------------|
| `targets`              | string[]          | Yes*     | Target URLs (like `-t`). At least one target or url is required.            |
| `urls`                 | string[]          | Yes*     | Alias for `targets`. Both fields are merged if provided.                    |
| `dry_run`              | bool              | No       | Resolve and validate the request (profile, strategy, phases, pace, output formats) and return `200` without creating a scan record or launching the runner. A dry run is answered even while the project has a scan running |
| `strategy`             | string            | No       | Strategy preset: `lite`, `balanced`, `deep`                                 |
| `only`                 | string            | No       | Run only these phases (like `--only`): one phase or a comma-separated list. Accepts aliases. |
| `skip`                 | string[]          | No       | Skip specific phases (like `--skip`). Accepts aliases.                      |
| `modules`              | string[]          | No       | Module IDs with fuzzy match (like `-m`)                                     |
| `module_tags`          | string[]          | No       | Filter modules by tag (like `--module-tag`)                                 |
| `concurrency`          | int               | No       | Number of parallel workers                                                  |
| `timeout`              | string            | No       | Request timeout as Go duration (e.g. `"30s"`)                               |
| `max_per_host`         | int               | No       | Maximum concurrent requests per host                                        |
| `rate_limit`           | int               | No       | Maximum request submissions per second                                      |
| `scanning_max_duration`| string            | No       | Total scan wall clock as a Go duration (like `--max-time` / `--scanning-max-duration`). It also seeds `scanning_pace.max_duration`, so each phase's budget is this value × its `duration_factor` (e.g. spidering gets `0.1 ×`). Unset, the scan is capped by `scanning_pace.scan_max_duration` (default `1h`) and the phases scale `scanning_pace.max_duration` (default `45m`). |
| `scope_origin`         | string            | No       | Scope origin mode: `all`, `relaxed`, `balanced`, `strict`                   |
| `heuristics_check`     | string            | No       | Heuristics check level: `none`, `basic`, `advanced`                         |
| `headers`              | map[string]string | No       | Custom HTTP headers included in all requests                                |
| `scanning_profile`     | string            | No       | Scanning profile name or path                                               |
| `intensity`            | string            | No       | Scan intensity preset: `"quick"`, `"balanced"`, or `"deep"`. Resolves to `scanning_profile` + `strategy`. Explicit `scanning_profile` or `strategy` fields override intensity. |

**Phase duration factors:**

`scanning_max_duration` sets the whole scan's wall clock and seeds the common
`scanning_pace.max_duration`. Each phase's budget is that value multiplied by
its `duration_factor` (`scanning_pace.<phase>.duration_factor`). Default
factors:

| Phase                | Default factor | Example (2h `scanning_max_duration`) |
|----------------------|----------------|--------------------------------------|
| `discovery`          | 0.5            | 1h                                   |
| `known-issue-scan`   | 0.5            | 1h                                   |
| `spidering`          | 0.1            | 12m                                  |
| `external-harvest`   | 0.1            | 12m                                  |
| `dynamic-assessment` | 1.0            | 2h                                   |
| `probe`              | unset (0)      | 2h (the common value, unscaled)      |

Every phase deadline is also cut short by the scan's total clock, and
`scanning_pace.reserve` (default `dynamic_assessment: 0.5`,
`known_issue_scan: 0.1`) keeps that share of the total for the later phases the
run plans, so an early phase cannot spend it. A factor-derived spidering budget
is raised to at least 60s, capped at half of `scanning_max_duration`. What each
budget bounds (per target, per leg, or the whole phase) differs by phase; see
[native scan phases](../guides/native-scan-phases.md#what-max_duration-bounds-in-each-phase).
A per-phase `scanning_pace.<phase>.max_duration` in the YAML config takes
precedence over the factor calculation.

**Phase names and aliases:**

The same vocabulary as the CLI's `--only` / `--skip`
(`internal/runner/native_plan.go`).

| Canonical name       | Aliases                                                    | `only` | `skip` |
|----------------------|------------------------------------------------------------|--------|--------|
| `ingestion`          | `ingest`, `ingesting`                                      | yes    | yes    |
| `probe`              | `probing`, `httpx`, `alive`, `sweep`                       | yes    | yes    |
| `fingerprint`        | `fp`, `tech`, `recon`                                      | yes    | yes    |
| `discovery`          | `discover`, `discovering`, `deparos`                       | yes    | yes    |
| `external-harvest`   | `harvest`, `harvesting`, `external-harvester`, `external_harvester` | yes | yes |
| `spidering`          | `spider`, `spitolas`, `crawl`, `crawling`, `crawler`       | yes    | yes    |
| `known-issue-scan`   | `cve`, `kis`, `known-issue`, `known-issues`                | yes    | yes    |
| `dynamic-assessment` | `dast`, `audit`, `assessment`, `assess`                    | yes    | yes    |
| `extension`          | `ext`, `extensions`                                        | yes    | yes    |
| `heuristics-check`   | `heuristics`, `heuristic`                                  | yes    | yes    |
| `port-sweep`         | `ports`, `portsweep`, `port-scan`                          | yes    | yes    |
| `targeted-respider`  | `respider`, `re-spider`                                    | yes (with `spidering`/`discovery`) | yes |
| `harvest-probe`      | `harvest-check`                                            | no     | yes    |
| `param-mining`       | `params`, `arjun`, `param-miner`                           | no     | yes    |
| `preflight`          | —                                                          | no     | yes    |

`vigolium strategy` (or `vigolium strategy -j`, field `phases`) prints the table generated by the current binary.

> **Note:** `only` and `skip` are mutually exclusive — providing both returns `400`.

```bash
# Scan a target with default strategy
curl -s -X POST http://localhost:9002/api/scans/run \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d '{
    "targets": ["https://example.com"]
  }' | jq .

# Using "urls" alias
curl -s -X POST http://localhost:9002/api/scans/run \
  -H "Content-Type: application/json" \
  -d '{
    "urls": ["https://example.com", "https://api.example.com"]
  }' | jq .

# Lite strategy, discovery only, with custom headers
curl -s -X POST http://localhost:9002/api/scans/run \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d '{
    "targets": ["https://example.com"],
    "strategy": "lite",
    "only": "discovery",
    "headers": {"Authorization": "Bearer tok123"},
    "concurrency": 20,
    "timeout": "10s"
  }' | jq .

# Dry run — validate params without launching the scan
curl -s -X POST http://localhost:9002/api/scans/run \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d '{
    "targets": ["https://example.com"],
    "strategy": "deep",
    "dry_run": true
  }' | jq .
```

**Response (202):**

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "status": "running",
  "message": "scan started",
  "targets_count": 1,
  "scan_mode": "target",
  "resolved": {"strategy": "balanced", "concurrency": 25, "rate_limit": 100, "max_per_host": 40}
}
```

`resolved` is the pace the scan will run with. The request goes through the same resolution as `vigolium scan`: profile, then strategy (a `lite` ceiling of concurrency 10, rate limit 20 and max-per-host 10 narrows every value the request left unset), then `scanning_pace`. A positive `concurrency`, `rate_limit` or `max_per_host` in the request is explicit and is never narrowed. Dry-run responses carry it too. An unknown profile, strategy or phase, or an invalid `scanning_pace`, is a `400`.

**Response — dry run (200):**

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "status": "dry_run",
  "message": "scan validated (dry run)",
  "targets_count": 1,
  "scan_mode": "target",
  "resolved": {"strategy": "deep", "concurrency": 25, "rate_limit": 100, "max_per_host": 40}
}
```

A dry run persists nothing: the `scan_uuid` it returns names no scan record
(`GET /api/scans/:uuid` answers `404`), and no runner is built.

**Scan Configuration output:**

When a scan starts (via API or CLI), the runner logs a configuration summary to stderr showing the effective settings. This is useful for verifying that `scanning_max_duration` and per-phase duration factors are applied correctly.

```
✦ Scan Configuration
  ℹ Project: my-project-uuid
  ℹ Strategy: balanced
  ℹ Phases: ✓ ExternalHarvest (12m0s, x0.1) | ✓ Spidering (12m0s, x0.1) | ✓ Discovery (1h0m0s, x0.5)
            ✓ KnownIssueScan (1h0m0s, x0.5) | ✓ Audit (2h0m0s, x1.0)
  ℹ Speed: concurrency=50 | rate-limit=100 | max-per-host=10
  ℹ Modules: 42 active, 12 passive
```

**Error responses:**

| Code | Condition                                                                 |
|------|---------------------------------------------------------------------------|
| 400  | Missing targets, invalid parameters, or missing DB                         |
| 409  | The project already has a scan running                                    |
| 500  | Failed to create scan runner                                              |

---

### GET /api/scan/status — Scan Status

Returns the status of the current or most recent scan. The `status` field reflects pause state when applicable.

```bash
curl -s http://localhost:9002/api/scan/status \
  -H "X-Project-UUID: my-project-uuid" | jq .
```

**Running:**

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "scan-abc123",
  "running": true,
  "status": "running"
}
```

**Paused:**

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "scan-abc123",
  "running": true,
  "status": "paused"
}
```

**Idle (no scan running):**

```json
{
  "project_uuid": "my-project-uuid",
  "running": false,
  "status": "idle"
}
```

---

## Scan Modes

Every scan record has a `scan_mode` field that indicates how the scan was triggered. This helps distinguish between different scanning workflows when reviewing scan history.

| Mode          | Origin                                   | Description                                                                                    |
|---------------|------------------------------------------|------------------------------------------------------------------------------------------------|
| `full`        | `vigolium scan`, `vigolium run`          | Native scan; with `--all-records`, a batch scan over all in-scope HTTP records in the database   |
| `target`      | `POST /api/scans/run`                    | API-initiated scan targeting a specific URL or scope                                           |
| `incremental` | Server scan-on-receive                   | Continuous scan that processes each HTTP record as it is ingested into the server (proxy, Burp, etc.) |
| `single`      | `POST /api/scan-url`                     | One-off scan of a single URL with optional method, body, and headers                           |
| `selective`   | `POST /api/scan-records`                 | Scan a specific set of HTTP records by UUID                                                    |

---

## Scan History

### GET /api/scans — List Scans

Returns paginated scan history ordered by creation date (newest first).

**Query parameters:**

| Parameter | Type | Default | Description                          |
|-----------|------|---------|--------------------------------------|
| `limit`   | int  | 50      | Number of scans to return (max 500)  |
| `offset`  | int  | 0       | Offset for pagination                |

```bash
# List recent scans
curl -s http://localhost:9002/api/scans \
  -H "X-Project-UUID: my-project-uuid" | jq .

# Paginate
curl -s 'http://localhost:9002/api/scans?limit=10&offset=0' \
  -H "X-Project-UUID: my-project-uuid" | jq .
```

```json
{
  "project_uuid": "my-project-uuid",
  "data": [
    {
      "uuid": "scan-abc123",
      "name": "api-scan",
      "status": "completed",
      "completeness": "partial",
      "stop_reason": "scan_budget",
      "phase_outcomes": [
        {
          "phase": "discovery",
          "state": "partial",
          "reasons": ["targets_failed"],
          "limits": ["target_budget"],
          "errors": 2,
          "message": "dial tcp: no such host",
          "duration_ms": 41233
        },
        {
          "phase": "known-issue-scan",
          "state": "skipped",
          "reasons": ["scan_budget"],
          "duration_ms": 0
        }
      ],
      "scan_source": "api",
      "scan_mode": "incremental",
      "source_type": "local",
      "modules": "all",
      "total_findings": 5,
      "processed_count": 150,
      "started_at": "2026-02-16T15:00:00Z",
      "finished_at": "2026-02-16T15:05:00Z",
      "created_at": "2026-02-16T15:00:00Z"
    }
  ],
  "total": 12,
  "limit": 50,
  "offset": 0,
  "has_more": false
}
```

#### Scan completeness

`status` says whether the scan process reached its end. `completeness` says
whether the run actually covered the input it was given. They are independent,
and both are needed: a scan can reach its end having scanned half its records.

| Field | Type | Meaning |
|-------|------|---------|
| `completeness` | string | `complete`, `partial`, or **absent** — absent means *unknown*, which is what a row written by an older binary (or by a caller with no outcome data) honestly is. Never read an absent value as `complete`. |
| `stop_reason` | string | The single most useful explanation for a partial run: `scan_budget`, `cancelled`, or the first reason the first incomplete phase recorded. Absent on a complete run. |
| `phase_outcomes` | array | One object per phase that ran, plus one per planned phase that was never launched. |

Each phase outcome carries:

| Field | Type | Meaning |
|-------|------|---------|
| `phase` | string | Canonical phase id, the same vocabulary `--only`/`--skip` use. |
| `state` | string | `completed`, `partial`, `failed`, or `skipped`. |
| `reasons` | array | Why coverage was lost. Sorted and deduplicated. |
| `limits` | array | Configured bounds that were reached. A limit is **designed behaviour** and never downgrades a phase — a per-target time box firing is the scan working as asked. |
| `errors` | int | How many failures the phase reported. |
| `message` | string | The first error's text, truncated to 512 bytes. |
| `unprocessed` | int | Work items a worker dequeued and deliberately did not acknowledge, so a later run re-serves them. |
| `duration_ms` | int | Wall-clock time in the phase. |
| `persistence` | object | What became of the writes the phase's writers accepted: `accepted`, `committed`, `failed`, `unknown` (still in flight when the close deadline passed), `timed_out`. |

Reason and limit codes are a compatibility surface: codes are **added, never
renamed**. The current set is `phase_deadline`, `scan_budget`, `cancelled`,
`error`, `no_modules`, `drain_stalled`, `workers_abandoned`,
`deferred_flush_skipped`, `producer_abandoned`, `targets_failed`,
`targets_skipped`, `persistence_incomplete`, `round_error`,
`checkpoint_failed`, `input_incomplete`, `auth_unavailable`, `login_budget`,
and the limit `target_budget`.

`auth_unavailable` means configured authentication never reached the scan, so
the assessment probed an authenticated application anonymously; it always
appears alongside the specific cause when there is one (`login_budget` for the
2-minute total login budget, else `cancelled` or `scan_budget`). A wall of 401s
on such a scan is attributable rather than a finding about the application.

Record delivery is at-least-once: a curtailed phase leaves its durable cursor
*behind* the records it did not finish, so a `scan-on-receive` or `--scan-uuid`
successor re-serves them rather than skipping them. `unprocessed` says how many
that was; `checkpoint_failed` means the cursor could not be written at all and
the whole round will be re-served. `completeness` still matters beyond
reporting — a partial predecessor covered less than its target list, so it is not
a trustworthy baseline for "everything up to here was scanned".

---

### GET /api/scans/:uuid — Get Scan Detail

Returns a single scan by UUID.

```bash
curl -s http://localhost:9002/api/scans/scan-abc123 \
  -H "X-Project-UUID: my-project-uuid" | jq .
```

**Error responses:**

| Code | Condition            |
|------|----------------------|
| 400  | Missing UUID         |
| 404  | Scan not found       |
| 503  | Database unavailable |

---

### DELETE /api/scans/:uuid — Delete Scan

Deletes a scan record by UUID.

```bash
curl -s -X DELETE http://localhost:9002/api/scans/scan-abc123 \
  -H "X-Project-UUID: my-project-uuid" | jq .
```

```json
{
  "project_uuid": "my-project-uuid",
  "message": "scan deleted",
  "uuid": "scan-abc123"
}
```

**Error responses:**

| Code | Condition            |
|------|----------------------|
| 400  | Missing UUID         |
| 404  | Scan not found       |
| 503  | Database unavailable |

---

### POST /api/scans/:uuid/stop — Stop a Running Scan

Stops a specific running scan by UUID. The scan must be the currently active scan. Workers finish their current tasks before fully stopping.

```bash
curl -s -X POST http://localhost:9002/api/scans/scan-abc123/stop \
  -H "X-Project-UUID: my-project-uuid" | jq .
```

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "scan-abc123",
  "running": true,
  "status": "cancelling",
  "message": "scan stop requested, workers finishing current tasks"
}
```

**Error responses:**

| Code | Condition                                  |
|------|--------------------------------------------|
| 400  | Missing UUID                               |
| 409  | No scan running, or UUID is not the active scan |

---

### POST /api/scans/:uuid/pause — Pause a Running Scan

Pauses a running scan. Workers finish dispatching their current item then block until resumed; no new item is fetched or dispatched while paused. Active-module tasks that were already dispatched are not waited for and may still finish (sending their probes, recording findings) after the pause takes effect. The scan status is set to `"paused"` in the database.

```bash
curl -s -X POST http://localhost:9002/api/scans/scan-abc123/pause \
  -H "X-Project-UUID: my-project-uuid" | jq .
```

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "scan-abc123",
  "running": true,
  "status": "paused",
  "message": "scan paused, workers finishing current items"
}
```

**Error responses:**

| Code | Condition                                        |
|------|--------------------------------------------------|
| 400  | Missing UUID                                     |
| 409  | No scan running, UUID is not the active scan, or scan is already paused |

---

### POST /api/scans/:uuid/resume — Resume a Paused Scan

Resumes a previously paused scan. Blocked workers continue processing items and the scan status is set back to `"running"`.

```bash
curl -s -X POST http://localhost:9002/api/scans/scan-abc123/resume \
  -H "X-Project-UUID: my-project-uuid" | jq .
```

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "scan-abc123",
  "running": true,
  "status": "running",
  "message": "scan resumed"
}
```

**Error responses:**

| Code | Condition                                        |
|------|--------------------------------------------------|
| 400  | Missing UUID                                     |
| 409  | No scan running, UUID is not the active scan, or scan is not paused |

---

### POST /api/scans/:uuid/update — Update a Scan Record

Partially updates a native scan row and returns the updated scan. Omitted fields
stay unchanged, and `uuid`, `project_uuid` and `created_at` are ignored.

```bash
curl -s -X POST http://localhost:9002/api/scans/scan-abc123/update \
  -H "X-Project-UUID: my-project-uuid" \
  -H "Content-Type: application/json" \
  -d '{"name": "nightly staging scan"}' | jq .
```

| Code | Condition |
|---|---|
| 400 | Invalid body |
| 404 | No such scan in the request's project |
| 503 | Database unavailable |

---

### GET /api/scans/:uuid/logs — Get Scan Logs

Returns log output for a scan. The endpoint serves one of two response formats depending on what the server has on disk:

1. **`text/plain` runtime.log (preferred)** — When the scan's session directory contains a `runtime.log` file (the default for scans launched via the server today, including `/api/scan-url`, `/api/scan-request`, and `/api/scans/run`), the raw log is streamed as `text/plain; charset=utf-8`. ANSI color codes are preserved by default; pass `?strip=1` to strip them. This matches what the CLI `vigolium log` command streams.
2. **JSON envelope (legacy fallback)** — When no `runtime.log` exists (older scans that predate runtime.log persistence), the endpoint falls back to the `scan_logs` database table and returns the structured JSON envelope (`{"project_uuid": "...", "logs": [...], "total": N}`). The `level`, `phase`, `limit`, and `offset` query parameters apply only to this fallback path.

The structured `scan_logs` table captures log entries at multiple levels:

- **Structured events** (`info`, `warn`, `error`): Phase lifecycle events (start, complete, fail, skip), scan start/finish, pause/resume, configuration snapshots, and panic recovery.
- **Raw console output** (`trace`): Every line printed to the terminal during the scan, with ANSI color codes stripped. This includes phase headers, traffic lines (`❯ spider │ [200] GET ...`), progress feedback, and scan configuration banners.

**Query parameters:**

| Parameter | Type   | Default | Description                                                                                                   |
|-----------|--------|---------|---------------------------------------------------------------------------------------------------------------|
| `strip`   | bool   | `false` | (runtime.log path only) Strip ANSI color codes from the plain-text output                                     |
| `limit`   | int    | 100     | (JSON fallback only) Number of log entries to return                                                          |
| `offset`  | int    | 0       | (JSON fallback only) Offset for pagination                                                                    |
| `level`   | string |         | (JSON fallback only) Filter by log level: `trace`, `info`, `warn`, `error`. Use `trace` to replay raw console output. |
| `phase`   | string |         | (JSON fallback only) Filter by scan phase: `config`, `heuristics`, `harvest`, `spidering`, `discovery`, `known-issue-scan`, `audit`, `seed`. Use `config` to retrieve the scan configuration snapshot. |

```bash
# Stream the runtime.log (preferred, plain text)
curl -s http://localhost:9002/api/scans/scan-abc123/logs \
  -H "X-Project-UUID: my-project-uuid"

# Same, but strip ANSI color codes
curl -s 'http://localhost:9002/api/scans/scan-abc123/logs?strip=1' \
  -H "X-Project-UUID: my-project-uuid"

# Legacy JSON fallback — only used when runtime.log is not on disk

# Filter by level with pagination
curl -s 'http://localhost:9002/api/scans/scan-abc123/logs?level=error&limit=20' \
  -H "X-Project-UUID: my-project-uuid" | jq .

# Replay raw console output (terminal log)
curl -s 'http://localhost:9002/api/scans/scan-abc123/logs?level=trace' \
  -H "X-Project-UUID: my-project-uuid" | jq .

# Get only spidering phase logs
curl -s 'http://localhost:9002/api/scans/scan-abc123/logs?phase=spidering' \
  -H "X-Project-UUID: my-project-uuid" | jq .

# Get scan configuration snapshot
curl -s 'http://localhost:9002/api/scans/scan-abc123/logs?phase=config' \
  -H "X-Project-UUID: my-project-uuid" | jq .

# Combine filters: structured discovery events only
curl -s 'http://localhost:9002/api/scans/scan-abc123/logs?level=info&phase=discovery' \
  -H "X-Project-UUID: my-project-uuid" | jq .
```

**Response — runtime.log (`Content-Type: text/plain`):**

```
✦ Scan Configuration
  ℹ Project: my-project-uuid
  ℹ Strategy: balanced
  ℹ Phases: ✓ Spidering | ✓ Discovery | ✓ Audit
✦ Spidering  browser-based crawling to discover dynamic content and API endpoints
❯ spider │ [200] GET text/html http://localhost:3000/
❯ spider │ [200] GET application/json http://localhost:9002/api/projects
✦ Discovery  ingest input + content discovery into database
...
```

**Response — structured events (`level=info`, JSON fallback):**

```json
{
  "project_uuid": "my-project-uuid",
  "logs": [
    {
      "id": 1,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "message": "scan started",
      "created_at": "2026-02-16T15:00:00Z"
    },
    {
      "id": 2,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "phase": "config",
      "message": "scan configuration snapshot",
      "metadata": "{\"project_uuid\":\"my-project-uuid\",\"targets\":[\"https://example.com\"],\"strategy\":\"balanced\",\"concurrency\":50,\"rate_limit\":100,\"max_per_host\":10,\"active_modules\":152,\"passive_modules\":93,\"spidering_enabled\":true,\"discovery_enabled\":true,\"known_issue_scan_enabled\":false}",
      "created_at": "2026-02-16T15:00:00Z"
    },
    {
      "id": 3,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "phase": "heuristics",
      "message": "phase started",
      "created_at": "2026-02-16T15:00:01Z"
    },
    {
      "id": 4,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "phase": "heuristics",
      "message": "phase completed",
      "created_at": "2026-02-16T15:00:02Z"
    },
    {
      "id": 5,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "phase": "spidering",
      "message": "phase started",
      "created_at": "2026-02-16T15:00:02Z"
    },
    {
      "id": 6,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "phase": "spidering",
      "message": "phase completed",
      "created_at": "2026-02-16T15:01:30Z"
    },
    {
      "id": 7,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "phase": "discovery",
      "message": "phase started",
      "created_at": "2026-02-16T15:01:31Z"
    },
    {
      "id": 8,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "phase": "discovery",
      "message": "soft-deduplicated 42 similar records",
      "created_at": "2026-02-16T15:02:30Z"
    },
    {
      "id": 9,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "phase": "discovery",
      "message": "phase completed",
      "created_at": "2026-02-16T15:03:00Z"
    },
    {
      "id": 10,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "phase": "audit",
      "message": "phase started",
      "metadata": "{\"active_modules\":127,\"passive_modules\":85}",
      "created_at": "2026-02-16T15:03:01Z"
    },
    {
      "id": 11,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "phase": "audit",
      "message": "phase completed",
      "created_at": "2026-02-16T15:10:00Z"
    },
    {
      "id": 12,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "message": "scan finished",
      "created_at": "2026-02-16T15:10:01Z"
    }
  ],
  "total": 12
}
```

**Response — raw console output (`level=trace`, JSON fallback):**

```json
{
  "project_uuid": "my-project-uuid",
  "logs": [
    {
      "id": 100,
      "scan_uuid": "scan-abc123",
      "level": "trace",
      "phase": "heuristics",
      "message": "✦ HeuristicsCheck  probing CLI target root pages to optimize phase selection",
      "created_at": "2026-02-16T15:00:01Z"
    },
    {
      "id": 101,
      "scan_uuid": "scan-abc123",
      "level": "trace",
      "phase": "heuristics",
      "message": "◆ Level: basic | Targets: 1",
      "created_at": "2026-02-16T15:00:01Z"
    },
    {
      "id": 102,
      "scan_uuid": "scan-abc123",
      "level": "trace",
      "phase": "spider",
      "message": "✦ Spidering  browser-based crawling to discover dynamic content and API endpoints",
      "created_at": "2026-02-16T15:00:02Z"
    },
    {
      "id": 103,
      "scan_uuid": "scan-abc123",
      "level": "trace",
      "phase": "spider",
      "message": "❯ spider │ [200] GET text/html http://localhost:3000/",
      "created_at": "2026-02-16T15:00:03Z"
    },
    {
      "id": 104,
      "scan_uuid": "scan-abc123",
      "level": "trace",
      "phase": "spider",
      "message": "❯ spider │ [200] GET application/json http://localhost:9002/api/projects",
      "created_at": "2026-02-16T15:00:04Z"
    },
    {
      "id": 105,
      "scan_uuid": "scan-abc123",
      "level": "trace",
      "phase": "discovery",
      "message": "✦ Discovery  ingest input + content discovery into database",
      "created_at": "2026-02-16T15:01:31Z"
    }
  ],
  "total": 580
}
```

**Response — configuration snapshot (`phase=config`, JSON fallback):**

```json
{
  "project_uuid": "my-project-uuid",
  "logs": [
    {
      "id": 2,
      "scan_uuid": "scan-abc123",
      "level": "info",
      "phase": "config",
      "message": "scan configuration snapshot",
      "metadata": "{\"project_uuid\":\"my-project-uuid\",\"targets\":[\"https://example.com\"],\"strategy\":\"balanced\",\"scanning_profile\":\"\",\"concurrency\":50,\"rate_limit\":100,\"max_per_host\":10,\"heuristics_check\":\"basic\",\"scope_origin_mode\":\"relaxed\",\"active_modules\":152,\"passive_modules\":93,\"spidering_enabled\":true,\"discovery_enabled\":true,\"known_issue_scan_enabled\":false,\"external_harvest\":false,\"skip_dynamic\":false}",
      "created_at": "2026-02-16T15:00:00Z"
    }
  ],
  "total": 1
}
```

**Log entry fields:**

| Field        | Type   | Description                                                                                       |
|--------------|--------|---------------------------------------------------------------------------------------------------|
| `id`         | int    | Auto-incrementing log entry ID                                                                    |
| `scan_uuid`  | string | UUID of the scan this log belongs to                                                              |
| `level`      | string | Log level: `trace`, `info`, `warn`, or `error`                                                    |
| `phase`      | string | Scan phase (see table below), or empty for global events (scan start/finish, pause/resume)        |
| `message`    | string | Human-readable log message. For `trace` entries, this is the raw console line with ANSI codes stripped. |
| `metadata`   | string | Optional JSON blob with structured context. Present on config snapshots and phase-start events.   |
| `created_at` | string | ISO 8601 timestamp                                                                                |

**Phase values:**

| Phase                | Description                                                       |
|----------------------|-------------------------------------------------------------------|
| `config`             | Scan configuration snapshot (logged once at scan start)           |
| `heuristics`         | Target root page probing to optimize phase selection              |
| `harvest`            | External URL harvesting from intelligence sources                 |
| `spidering`          | Browser-based crawling                                            |
| `discovery`          | Input ingestion + content discovery                               |
| `seed`               | CLI target seeding (when discovery is skipped)                    |
| `known-issue-scan`   | Known issue scan (Nuclei + native secret detection)               |
| `audit`              | Active/passive module scanning                                    |

**Log levels:**

| Level   | Description                                                                                       |
|---------|---------------------------------------------------------------------------------------------------|
| `trace` | Raw console output lines (ANSI-stripped). High volume — includes traffic lines, phase banners, progress feedback. Buffered and batch-inserted every 2 seconds. |
| `info`  | Structured lifecycle events: phase start/complete/skip, config snapshots, scan start/finish.       |
| `warn`  | Non-fatal issues: phase deduplication failures, heuristics warnings.                              |
| `error` | Phase failures, panic recovery, critical errors.                                                  |

**Error responses:**

| Code | Condition            |
|------|----------------------|
| 400  | Missing UUID         |
| 404  | Scan not found       |
| 503  | Database unavailable |

---

## Selective Record Scan

### POST /api/scan-records — Scan Specific HTTP Records

Starts an asynchronous scan on specific HTTP records identified by UUID. Returns `202 Accepted` on success or `409 Conflict` if a scan is already running. Only one scan can run at a time.

**Request body:**

| Field            | Type     | Required | Description                               |
|------------------|----------|----------|-------------------------------------------|
| `record_uuids`   | string[] | Yes      | UUIDs of HTTP records to scan             |
| `enable_modules` | string[] | No       | Restrict scan to specific module IDs      |

```bash
# Scan specific records
curl -s -X POST http://localhost:9002/api/scan-records \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d '{
    "record_uuids": ["abc-123", "def-456", "ghi-789"]
  }' | jq .

# Scan with specific modules
curl -s -X POST http://localhost:9002/api/scan-records \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d '{
    "record_uuids": ["abc-123"],
    "enable_modules": ["xss-light-url-params", "sqli-error-based"]
  }' | jq .
```

**Response (202):**

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "status": "running",
  "message": "selective scan started",
  "records_to_scan": 3
}
```

**Error responses:**

| Code | Condition                                    |
|------|----------------------------------------------|
| 400  | Missing `record_uuids` or no valid records found |
| 409  | A scan is already running                    |
| 503  | Database unavailable                         |

Use `GET /api/scan/status` or `GET /api/scans/:uuid` to check scan progress.

---

### POST /api/scan-all-records — Scan All DB Records

Scans existing HTTP records from the database with optional filtering. Equivalent to the DB-record scan mode, but as a dedicated route with rich filtering options.

Returns `202 Accepted` on success, `200 OK` for dry runs, or `409 Conflict`
if the project already has a scan running.

**Request body:**

| Field                  | Type              | Required | Description                                                                 |
|------------------------|-------------------|----------|-----------------------------------------------------------------------------|
| `hostname`             | string            | No       | Hostname filter (supports `*` wildcards, e.g. `*.example.com`)             |
| `methods`              | string[]          | No       | HTTP methods filter (e.g. `["GET", "POST"]`)                               |
| `path`                 | string            | No       | Path filter (supports `*` wildcards, e.g. `/api/*`)                        |
| `status_codes`         | int[]             | No       | Status code filter (e.g. `[200, 301]`)                                     |
| `source`               | string            | No       | Record source filter (e.g. `ingest-server`, `scanner`)                     |
| `search`               | string            | No       | Search across URL and path                                                 |
| `min_risk_score`       | int               | No       | Minimum risk score filter                                                  |
| `remark`               | string            | No       | Remark substring filter                                                    |
| `force`                | bool              | No       | Force full rescan (scan mode `full` vs `incremental`)                      |
| `dry_run`              | bool              | No       | Count matching records without launching the scan                          |
| `modules`              | string[]          | No       | Module IDs with fuzzy match (like `-m`)                                     |
| `module_tags`          | string[]          | No       | Filter modules by tag (like `--module-tag`)                                 |
| `concurrency`          | int               | No       | Number of parallel workers                                                  |
| `timeout`              | string            | No       | Request timeout as Go duration (e.g. `"30s"`)                               |
| `max_per_host`         | int               | No       | Maximum concurrent requests per host                                        |
| `rate_limit`           | int               | No       | Maximum request submissions per second                                      |
| `scanning_max_duration`| string            | No       | Global max scan duration as Go duration. Per-phase durations are derived using `duration_factor` (see [phase duration factors](#post-apiscansrun--run-target-scan) above). |
| `heuristics_check`     | string            | No       | Heuristics check level: `none`, `basic`, `advanced`                         |
| `headers`              | map[string]string | No       | Custom HTTP headers included in all requests                                |
| `scanning_profile`     | string            | No       | Scanning profile name or path                                               |
| `intensity`            | string            | No       | Scan intensity preset: `"quick"`, `"balanced"`, or `"deep"`. Resolves to `scanning_profile` + `strategy`. |

```bash
# Scan all records (no filters)
curl -s -X POST http://localhost:9002/api/scan-all-records \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d '{}' | jq .

# Scan only records matching a hostname
curl -s -X POST http://localhost:9002/api/scan-all-records \
  -H "Content-Type: application/json" \
  -H "X-Project-UUID: my-project-uuid" \
  -d '{
    "hostname": "*.example.com",
    "modules": ["xss-light-url-params", "sqli-error-based"]
  }' | jq .

# Scan POST requests with high risk score
curl -s -X POST http://localhost:9002/api/scan-all-records \
  -H "Content-Type: application/json" \
  -d '{
    "methods": ["POST", "PUT"],
    "min_risk_score": 5,
    "force": true
  }' | jq .

# Dry run — count matching records without scanning
curl -s -X POST http://localhost:9002/api/scan-all-records \
  -H "Content-Type: application/json" \
  -d '{
    "hostname": "api.example.com",
    "dry_run": true
  }' | jq .
```

**Response (202):**

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "status": "running",
  "message": "all-records scan started",
  "records_to_scan": 142,
  "scan_mode": "full",
  "resolved": {"strategy": "balanced", "concurrency": 25, "rate_limit": 100, "max_per_host": 40}
}
```

This route always runs dynamic-assessment only. The strategy (from `intensity` or `default_strategy`) sets the pace ceiling but not the phases. A `scanning_profile` or `intensity` that cannot be loaded is a `400`.

**Response — dry run (200):**

```json
{
  "project_uuid": "my-project-uuid",
  "scan_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "status": "dry_run",
  "message": "scan record created (dry run)",
  "records_to_scan": 142,
  "scan_mode": "incremental"
}
```

**Error responses:**

| Code | Condition                                    |
|------|----------------------------------------------|
| 400  | No records match filters, or invalid params  |
| 409  | A scan is already running                    |
| 503  | Database unavailable                         |
