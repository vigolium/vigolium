# Scanning Modes Overview

Vigolium supports multiple scanning modes depending on what you have available: just a URL, source code, an AI agent, or all of the above. This document helps you pick the right mode and understand the execution pipeline.

## Scanning Modes at a Glance

| Mode | What You Need | Command | What It Does |
|------|---------------|---------|--------------|
| **Lite** | URL | `vigolium scan -t URL --strategy lite` | Dynamic-assessment only, no discovery |
| **Balanced** | URL | `vigolium scan -t URL` | Discovery + spidering + dynamic-assessment + known-issue-scan |
| **Deep** | URL | `vigolium scan -t URL --strategy deep` | Adds external harvesting to balanced |
| **Single URL** | URL | `vigolium scan-url URL` | One-shot scan of a single URL |
| **Single Request** | Raw HTTP | `vigolium scan-request -i request.txt` | One-shot scan of a raw HTTP request |
| **Extension** | URL + JS/YAML extensions | `vigolium run extension -t URL --ext script.js` | Run only custom extension modules |
| **Agent (query)** | Source code | `vigolium agent query --prompt-template X --source ./app` | AI-powered single-shot code review |
| **Agent (swarm)** | URL ± source | `vigolium agent swarm -t URL [--source ./app]` | AI plans modules + extensions, native scanner runs them, optional triage loop |
| **Agent (autopilot)** | URL ± source | `vigolium agent autopilot -t URL [--source ./app]` | One long LLM session driving the scan autonomously |
| **Agent (audit)** | Source code | `vigolium agent audit --source ./app` | Foreground multi-phase AI source-code audit |

## Decision Guide

```
Do you want AI in the loop?
├── No
│   ├── Quick single-URL test? ──────────── vigolium scan-url <URL>
│   ├── Want fast results? ──────────────── vigolium scan -t URL --strategy lite
│   ├── Standard scan? ─────────────────── vigolium scan -t URL
│   ├── Maximum external recon? ─────────── vigolium scan -t URL --strategy deep
│   └── Custom extension scripts only? ──── vigolium run extension -t URL --ext script.js
│
└── Yes
    ├── Have source code only (no live target)?
    │   ├── One-shot code review? ───────── vigolium agent query --prompt-template security-code-review --source ./app
    │   └── Multi-phase AI audit? ────────── vigolium agent audit --source ./app
    │
    └── Have a target URL?
        ├── AI directs the native scanner ── vigolium agent swarm -t URL [--source ./app]
        └── AI is the scanner ───────────── vigolium agent autopilot -t URL [--source ./app]
```

## Phase Execution Pipeline

Phases execute in this order. Each strategy enables a subset of these phases:

```
1.  Heuristics Check    Probes each target's root page: classifies it (blank/HTML/JSON/XML/text;
                        SPA markers and link count at the advanced level), flags non-crawlable
                        roots to skip spidering, and seeds the per-host content class for DAST
2.  Port Sweep          Alternate HTTP(S) ports on the target hosts (deep or --follow-subdomains)
3.  External Harvest    Query Wayback, CommonCrawl, AlienVault OTX, URLScan, VirusTotal (never contacts the target)
4.  Harvest Probe       Liveness check of harvested URLs before later phases scan them (internal)
5.  Spidering           Browser-based crawling (Chromium), SPA support, form filling
6.  Probe               One request per target host, passive modules only (opt-in)
7.  Fingerprint         Per-origin well-known paths, favicon, CORS, OPTIONS, vhosts (opt-in)
8.  Discovery           Content discovery (brute-force dirs/files, JS analysis) + input ingestion
9.  Targeted Re-Spider  Re-crawls rich/SPA routes that discovery surfaced
10. Seed                Seeds the CLI targets when ingestion is skipped (internal)
11. Param Mining        Hidden-parameter mining for the assessment (deep or --param-mining; internal)
12. DynamicAssessment   Active + passive scanner modules (and enabled extensions) against stored records
13. KnownIssueScan      Known Issue Scan (Nuclei templates + native secret detector)
```

Extensions run inside DynamicAssessment when `--ext` or `--only extension` is
used; `extension` is a selectable phase name, not a separate step.

## Strategy Comparison

| Phase | Lite | Balanced | Deep |
|-------|:----:|:--------:|:----:|
| External Harvesting | - | - | yes |
| Discovery | - | yes | yes |
| Spidering | - | yes | yes |
| DynamicAssessment | yes | yes | yes |
| KnownIssueScan | - | yes | yes |

**Balanced** is the default strategy when `--strategy` is not specified.

## Phase Aliases

Every phase accepts these spellings with `--only`, `--skip` and `vigolium run`
(from `internal/runner/native_plan.go`; `vigolium strategy -j` lists them too):

| Canonical Phase | Aliases |
|-----------------|---------|
| `ingestion` | `ingest`, `ingesting` |
| `probe` | `probing`, `httpx`, `alive`, `sweep` |
| `fingerprint` | `fp`, `tech`, `recon` |
| `discovery` | `discover`, `discovering`, `deparos` |
| `external-harvest` | `harvest`, `harvesting`, `external-harvester`, `external_harvester` |
| `spidering` | `spider`, `spitolas`, `crawl`, `crawling`, `crawler` |
| `known-issue-scan` | `cve`, `kis`, `known-issue`, `known-issues` |
| `dynamic-assessment` | `dast`, `audit`, `assessment`, `assess` |
| `extension` | `ext`, `extensions` |
| `heuristics-check` | `heuristics`, `heuristic` |
| `port-sweep` | `ports`, `portsweep`, `port-scan` |
| `harvest-probe` | `harvest-check` (`--skip` only) |
| `targeted-respider` | `respider`, `re-spider` |
| `param-mining` | `params`, `arjun`, `param-miner` (`--skip` only) |
| `preflight` | — (`--skip` only) |

`seed` is internal and accepted by neither flag. `harvest-probe`,
`param-mining` and `preflight` cannot run alone, so `--only` rejects them.

## Phase Control: `--only` and `--skip`

These two flags are **mutually exclusive**. Using both produces an error.

### `--only <phase>` — Run a Single Phase

Disables all other phases and turns off heuristics (unless `heuristics-check` is listed). Separate several phases with commas.

```bash
# Run only content discovery
vigolium scan -t https://example.com --only discovery

# Run only dynamic-assessment (skip all discovery)
vigolium scan -t https://example.com --only dynamic-assessment
# Run only custom extensions (skip built-in modules)
vigolium scan -t https://example.com --only extension
# Or using the alias:
vigolium scan -t https://example.com --only ext
```

Valid values: `ingestion`, `probe`, `fingerprint`, `discovery`, `external-harvest`, `spidering`, `known-issue-scan`, `dynamic-assessment`, `extension`, `heuristics-check`, `port-sweep`, `targeted-respider`, or any alias above

### `--skip <phase>` — Skip Specific Phases

Disables named phases while keeping all others enabled by the strategy.

```bash
# Skip spidering in a balanced scan
vigolium scan -t https://example.com --skip spidering

# Skip both discovery and known-issue-scan
vigolium scan -t https://example.com --skip discovery --skip known-issue-scan
```

Valid values: every phase in the alias table above, or any of its aliases (`seed` cannot be skipped)

### `vigolium run <phase>` Shortcut

`vigolium run <phase>` is a direct alias for `vigolium scan --only <phase>`:

```bash
# These are equivalent:
vigolium run discovery -t https://example.com
vigolium scan -t https://example.com --only discovery

# Run only extension modules:
vigolium run extension -t https://example.com --ext my-scanner.js
# Equivalent to:
vigolium scan -t https://example.com --only extension --ext my-scanner.js
```

## Scanning Profiles

A **scanning strategy** only toggles phases on/off. A **scanning profile** goes further — it bundles strategy, pace, scope, discovery, spidering, and module configuration into a single YAML file that overrides the main config when selected.

### Using a Profile

```bash
# Use the built-in standard profile
vigolium scan -t https://example.com --scanning-profile standard

# Use a custom profile by name (resolved from profiles_dir)
vigolium scan -t https://example.com --scanning-profile api-pentest

# Use a profile by path
vigolium scan -t https://example.com --scanning-profile ~/profiles/custom.yaml

# Show strategies, phases, intensities, agent modes, and available profiles
vigolium strategy
```

### Creating a Custom Profile

Create a YAML file in `~/.vigolium/profiles/`. The first line can contain a `# description:` comment that appears in `vigolium strategy`.

A profile can override any combination of these config sections (omitted sections keep their main config values):

```yaml
# description: Fast API-focused scan with minimal discovery
scanning_strategy:
  default_strategy: lite

scanning_pace:
  concurrency: 100
  rate_limit: 200

discovery:
  mode: files_only

known_issue_scan:
  enrich_targets: false         # host-level only (faster)

dynamic-assessment:
  max_findings_per_module: 10   # cap noisy modules
  enabled_modules:
    active_modules:
      - sqli-error-based
      - xss-light-url-params
    passive_modules:
      - all

scope:
  path:
    include:
      - "/api/*"
```

Overridable sections: `scanning_strategy`, `scanning_pace`, `discovery`, `spidering`, `known_issue_scan`, `dynamic-assessment`, `external_harvester`, `mutation_strategy`, `scope`.

### Profile Configuration

Set a default profile or change the profiles directory in `vigolium-configs.yaml`:

```yaml
scanning_strategy:
  scanning_profile: ""                    # empty = no profile, use default_strategy
  profiles_dir: ~/.vigolium/profiles/     # directory for profile YAML files
```

### Override Precedence

Profiles slot between CLI flags and the main config file:

1. CLI flags (`--strategy`, `-c`, `--discover-max-time`, etc.)
2. `--scanning-profile` / `scanning_strategy.scanning_profile`
3. Main config file (`vigolium-configs.yaml`)
4. Built-in defaults

## Detailed Guides

- [Strategies](strategies.md) — Per-strategy phase walkthrough and tuning
- [Authentication](authentication.md) — Multi-session scanning, IDOR/BOLA
- [How a scan works](../architecture/native-scan.md) — End-to-end pipeline architecture
- [Phase reference](phases/) — Per-phase deep dives (discovery, spidering, dynamic-assessment, extension, known-issue-scan)
- [Agent mode](../agentic-scan/agent-mode.md) — AI-driven scan modes
- [Writing extensions](../customization/writing-extensions.md) — Custom JS/YAML extension modules
