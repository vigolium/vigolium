# Dynamic Assessment — Active Vulnerability Scanning

The dynamic-assessment phase is the scanning layer that sends modified requests to detect vulnerabilities. It receives traffic from all input sources (crawling, spidering, content discovery, manual ingestion) and systematically injects payloads at every insertion point to identify security issues.

CLI aliases: `audit`, `dast`, `assessment`.

## How It Works

```
HttpRequestResponse (from any source)
  │
  ▼
┌──────────────────────────────────────────────────┐
│  Executor (worker pool)                           │
│  1. Fetch baseline response                       │
│  2. Scope filtering + static file exclusion       │
│  3. Extract insertion points from request          │
│  4. Dispatch to matching modules                   │
└────────────────┬──────────────┬───────────────────┘
                 │              │
        ┌────────┘              └────────┐
        ▼                                ▼
┌───────────────────┐      ┌───────────────────────┐
│  Active Modules    │      │  Passive Modules       │
│  Send modified     │      │  Analyze existing      │
│  requests with     │      │  request/response      │
│  injected payloads │      │  without new traffic   │
└────────┬──────────┘      └──────────┬────────────┘
         │                            │
         └──────────┬─────────────────┘
                    ▼
             ResultEvent findings
```

## Insertion Points

Active modules inject payloads at specific locations in the request:

| Insertion Point | Description |
|-----------------|-------------|
| URL parameters | Query string values (`?key=PAYLOAD`) |
| Body parameters | POST body values |
| Cookies | Cookie values |
| Headers | HTTP header values |
| JSON values | Values within JSON request bodies |
| XML values/attributes | Values and attributes in XML bodies |
| URL path components | Folder and filename segments |
| Parameter names | Parameter key names (URL and body) — opt-in, see below |
| Entire body | Full request body replacement — opt-in, see below |

Parameter-name and entire-body points are built for every request but handed only to modules that ask for them (`modkit.ParamNameTypes`, `modkit.EntireBodyTypes`); `AllInsertionPointTypes`, `URLParamTypes` and `BodyParamTypes` exclude them. Today the reflected XSS URL scanner, reflected SSTI and error-based SQLi test parameter names, and insecure deserialization, XXE and prototype pollution declare the entire body.

Each insertion point provides `BuildRequest(payload)` to construct the modified request and `PayloadOffsets(payload)` to locate where the payload appears in the response.

## Module Types

### Active Modules

Active modules send modified requests and analyze responses to detect vulnerabilities. Three scan granularities:

| Method | Scope | Use Case |
|--------|-------|----------|
| `ScanPerInsertionPoint` | Per parameter | Injection bugs (XSS, SQLi, XXE) |
| `ScanPerRequest` | Per unique request | Logic flaws, access control |
| `ScanPerHost` | Per host | Host-level checks, once per target |

Each module declares which `ScanScope` and `InsertionPointType` it handles. The executor only dispatches matching work.

### Passive Modules

Passive modules analyze request/response pairs without generating traffic:

| Method | Scope | Use Case |
|--------|-------|----------|
| `ScanPerRequest` | Per request/response | Header checks, secret detection |
| `ScanPerHost` | Per host | Aggregate analysis, anomaly ranking |

Modules implementing the `Flusher` interface run finalization logic at scan end (e.g., anomaly baseline ranking).

## DiffScan Framework

Most injection-based modules use the shared DiffScan framework for differential response analysis:

1. **Probe** — defines break strings and escape payloads for a vulnerability class
2. **Attack** — tracks state across multiple probe attempts (baseline vs. current)
3. **ResponseSnapshot** — captures fingerprinted response attributes for comparison
4. **Reflection detection** — identifies how injected payloads manifest in responses
5. **Quantitative measurements** — statistical response changes (timing, size, keyword frequency)

A vulnerability is confirmed when injected payloads cause measurable, consistent deviations from the baseline response.

## Built-In Scan Checks

### Active
- Reflected XSS (context-aware: HTML, JS, attribute contexts)
- SQL injection (error-based, blind differential)
- XML external entity injection (XXE)
- Server-side request forgery (SSRF)
- OS command injection
- Path traversal

### Passive
- Missing security headers (CSP, HSTS, X-Frame-Options)
- Cookie security (HttpOnly, Secure, SameSite flags)
- CORS misconfiguration
- DOM-based XSS (JavaScript source analysis)
- Secret/API key exposure
- Source map detection
- Content-Type mismatch
- Mixed content
- OAuth misconfiguration

## Per-Module Finding Cap

To prevent noisy modules from flooding results, the executor caps findings emitted per module. Once a module reaches the limit, additional findings from that module are suppressed for the remainder of the **dynamic-assessment phase** — the cap is shared across every feedback round, not reset per round. Other phases are uncapped.

The count is of distinct finding identities admitted per module: repeated evidence for a root cause already admitted is still persisted (so the repository can merge it) but does not consume cap, and does not re-fire result callbacks or notifications — including when a later feedback round re-finds it. An insertion-point finding's identity is its module, rule, method, location (no query) and parameter, so payload and value variants of one finding never consume cap.

Dropped findings are never silent: the finished banner prints `N finding(s) not reported: --max-findings-per-module …` with the top modules, the phase outcome carries the `findings_per_module` limit and a `findings_capped` per-module count, and `phase.finished` / `scan.finished` events carry `findings_capped`.

```bash
# Override the default cap (default: 50)
vigolium scan -t https://example.com --max-findings-per-module 25

# Disable the cap (unlimited findings)
vigolium scan -t https://example.com --max-findings-per-module 0
```

The cap is a scan option exposed by `--max-findings-per-module`; it is not a
`dynamic-assessment` YAML key.

## Rate Limiting and Deduplication

- **Rate limiting** — 100 requests/s per server and 500 in all by default; a rate you set is one limit for the whole scan ([details](../../configuration.md#rate-limit))
- **Request deduplication** — prevents sending identical modified requests
- **Baseline caching** — caches baseline responses to avoid redundant fetches
- **Response buffer pooling** — recycles 32KiB buffers to reduce GC pressure
- **Body size enforcement** — drop, truncate, or skip scanning for oversized responses
