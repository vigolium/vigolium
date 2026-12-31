# Known-Issue Scan

The known-issue scan combines Nuclei templates with Vigolium's native,
in-process secret detector. Nuclei checks known CVEs and common
misconfigurations; the secret detector scans stored textual response bodies for
tokens, credentials, and other leaked secrets without launching an external
binary or writing temporary files.

In a full native run, this phase executes after dynamic assessment. It consumes
the records and paths collected by harvesting, spidering, discovery, and active
modules.

## How It Works

1. Resolve the in-scope hosts for the current scan.
2. Read distinct paths from the project database.
3. Build host-level or path-enriched Nuclei targets.
4. Run the selected Nuclei templates under the shared rate limits.
5. Independently scan stored response bodies with `pkg/secretscan`.
6. Group repeated values in live output and deduplicate persisted findings.

The Nuclei and secret-detector legs each receive a fresh phase-duration budget,
but both remain bounded by `--scanning-max-duration` when a total scan cap is
set.

A host is skipped for the rest of the Nuclei run only when 30 requests in a row
to it get no answer, over at least 10 seconds. A logged warning then names the
host. Failures of other hosts that a template or a redirect contacts do not
count against the target.

## Configuration

```yaml
known_issue_scan:
  tags: []
  exclude_tags: [dos]
  severities: [critical, high]
  templates_dir: ""
  enrich_targets: true
  severity_overrides:
    config-json-exposure-fuzz: medium
```

| Option | Description |
|---|---|
| `tags` | Include only Nuclei templates with these tags |
| `exclude_tags` | Exclude matching template tags |
| `severities` | Nuclei severity filter; the balanced default is critical/high |
| `templates_dir` | Custom Nuclei template directory (CLI `--known-issue-scan-templates-dir`, repeatable) |
| `templates` | When set, the only template sources run: files, directories, or paths relative to `templates_dir` (CLI `--known-issue-scan-templates`, repeatable; nuclei's `-t file.yaml`) |
| `enrich_targets` | Run templates on discovered path prefixes, not only host roots. A directory known only from the fingerprint phase's guesses, all answered 404 or 410, is skipped unless a `-t` target names it |
| `severity_overrides` | Remap recorded severity by template ID |
| `tech_selection` | `auto` (default) leaves out templates that cannot match the detected stack; `off` runs every template |

`wordpress-plugins-detect` and `wordpress-themes-detect` request about 125,000
wordlist paths per target. With `tech_selection: auto` they run only on targets
that may be WordPress. Up to nine requests per target decide: the target's page,
and files every WordPress install ships compared with random paths. They are
skipped only when every one of those files is plainly missing and nothing stored
in the project for the target (paths, responses, detected technology, findings)
points at WordPress. An error, a block, a login wall, a 403 or a check that used
a tenth of the phase's time runs them. Each sub-path target is checked on its
own, and the phase output names what was skipped.
`tech_selection: off`, `--known-issue-scan-tags` and
`--known-issue-scan-templates` run them without the check.

When every target is one loopback or private host, the phase starts at a quarter
of its request rate, as the other phases do, and doubles it every 10 seconds up
to the configured rate while the answers and a probe stay clean. A block or a
throttle returns it to the starting rate for the rest of the phase. A host behind
a CDN, or one that blocked or throttled an earlier phase, stays at the reduced
rate. `--no-waf-pacing` starts at the configured rate.

When known-issue scan is the only requested phase, Vigolium widens the default
severity selection to all levels. An explicit
`--known-issue-scan-severities` value still wins.

Discovery's inline secret detector is controlled separately:

```yaml
discovery:
  engine:
    disable_secret_scan: false
```

## CLI Usage

```bash
# Isolate the phase
vigolium scan https://example.com --only known-issue-scan
vigolium run known-issue-scan -t https://example.com

# Filter Nuclei templates
vigolium run known-issue-scan -t https://example.com \
  --known-issue-scan-severities critical,high \
  --known-issue-scan-tags cve,rce

# Skip it in a full scan
vigolium scan https://example.com --skip known-issue-scan
```

Aliases accepted by `run`, `--only`, and `--skip` include `cve`, `kis`, and
`known-issues`.
