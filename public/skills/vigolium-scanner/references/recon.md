# Passive recon: `vigolium recon`

Asks third parties what they already know about a target. This machine sends
nothing to the target, and stores nothing about it: no database, no project. Input is
arguments, `-T` files, or stdin (`-`).

- [Pick a lookup](#pick-a-lookup)
- [Read the result](#read-the-result)
- [From recon to a scan](#from-recon-to-a-scan)
- [Lookup notes](#lookup-notes)
- [Keys](#keys)

## Pick a lookup

| Question | Command |
|---|---|
| Which subdomains exist? | `vigolium recon subs target.example` |
| Which URLs are known? | `vigolium recon urls target.example` (`--full` lifts the caps) |
| What other domains does the owner have? | `vigolium recon related target.example --min-grade likely` |
| Which address ranges belong to an AS, address or company? | `vigolium recon asn AS64500` |
| What hostnames sit in a range? | `vigolium recon ptr 192.0.2.0/24` |
| Which ports are open, as seen by Shodan InternetDB? | `vigolium recon ports 192.0.2.0/24` |
| Which addresses are a CDN or firewall, and which may be the origin? | `vigolium recon cdn target.example` (`--exclude-cdn` keeps possible origins) |
| Which networks and hosting providers does it use? | `vigolium recon cluster -T hosts.txt` |
| Which other sites carry this analytics id? | `vigolium recon related UA-12345678` |
| What do Shodan, Censys or FOFA show? (needs a key) | `vigolium recon search 'ssl:"Example Inc"'` |
| Can mail from the domain be forged? Which vendors does it use? | `vigolium recon dns target.example` |
| Which Microsoft 365, Okta or Auth0 tenant? | `vigolium recon tenant target.example` |
| Which Android apps does it publish? | `vigolium recon apps target.example` |
| Do public code, gists, npm or PyPI packages, Docker Hub, Postman or Hugging Face mention it? | `vigolium recon code target.example` |
| What do web search engines find, such as on paste sites? | `vigolium recon web '"target.example"' --site pastebin.com` |
| Are there Notion or Trello pages about it? | `vigolium recon urls notion.so trello.com --match-url target` |
| Which sources does each lookup ask, and which lack a key? | `vigolium recon` (`vigolium man recon -j` for `sources` as data) |
| Which API keys were found? (names only) | `vigolium recon keys` |

`recon dns` interprets mail and vendor records. To resolve and store plain
records, use `vigolium dns`.

## Read the result

- Plain output is one value per line; `cdn`, `cluster`, `dns` and
  `tenant` print tab-separated columns. Use `-j`, or `--format tsv` for a cheaper table. `--fields` and
  `--compact` work as elsewhere.
- `-j` items name what they came from. The envelope adds `queries`, `sources`,
  `skipped_no_key` and `source_errors` (`[{source, query?, error}]`).
- **Read `source_errors` before saying something does not exist.** Free sources
  fail often, crt.sh above all.
- Exit 0: results, or every source answered with none. Exit 5: no results and
  some lookups failed. Exit 1: no source answered. Wait a minute before retrying
  a rate-limited source; do not run several lookups on crt.sh at once.

## From recon to a scan

Recon results are leads, not scope. Check each host against what you are allowed
to test, then scan only those:

```bash
vigolium recon subs target.example > hosts.txt
# drop what is out of scope from hosts.txt
vigolium run probe -T hosts.txt --format jsonl --no-response 2>/dev/null > sweep.jsonl   # sends traffic
jq -r 'select(.type=="http_record") | .data.url' sweep.jsonl > live.txt                  # which ones answer
vigolium scan -T live.txt --dry-run -j             # plan before scanning
```

Lookups chain, still without touching the target:

```bash
vigolium recon subs target.example | vigolium recon urls -
vigolium recon subs target.example | vigolium recon cluster -
vigolium recon asn AS64500 --sources ripestat | vigolium recon ptr - --max 20000
```

## Lookup notes

- **related**: `certs` reads the company name from the domain's certificates and
  searches for others issued to it. This can take minutes; `--name 'Example, Inc.'`
  skips the first half. `similar_names` lists other registered names; use one with
  `--name` only if it is the same company. Each domain is graded on DNS and RDAP
  evidence: `confirmed` (two strong signals), `likely`, `possible`, `lapsed` (no
  nameservers). Strong: `registrant`, `owned-ns`, `owned-mx`, `shared-token`. The
  rest, such as `org-cert`, `shared-ns` and `tag:…`, also occur between unrelated
  customers of one agency or host.
- **urls**: `--from`, `--to`, `--match-status`, `--filter-status`, `--match-type` and
  `--filter-type` filter archived captures; sources that cannot are in `skipped_no_filter`.
- **subs**: `--all` adds slow sources and ones billed per search. Ask before using it.
- **asn**: a company name search matches loosely; check `org`.
- **cdn**: `kind` is `cdn`, `waf`, `cloud` (hosting: can be the origin) or `none`,
  from the providers' published ranges. `none` means not in a known range.
- **cluster**: the first run in a week downloads an 11 MB AS table to `~/.cache`.
- **dns**: `email` is `protected`, `subdomains-spoofable`, `spoofable` or
  `no-mail`, and `detail` says why. `spf-dead-include` names a domain that does
  not exist: check whether it can be registered before reporting it.
- **tenant**: `confidence: name-match` means a tenant with that name exists, and
  anyone could own it. `--confirmed` hides those.
- **ports**: InternetDB is free for non-commercial use only. Its CVE ids are
  inferred from versions, not verified; never report them as findings.
- **search**: spends the engine's credits. Without `-e` it uses the engine in
  uncover's config, else shodan; `-e all` asks every engine with a key.
- **apps**: Google reads one file from the target to answer.
- **code**: only the `github` source needs a key (`GITHUB_TOKEN`). grep.app returns its
  best 10 files only. A row without a `path` is a repository, image or package whose
  name or description has the company part of the domain: a weak lead. Leaked keys in
  the output are secrets: report where they are, never use them.
- **web**: operators such as `site:` go in the query. From a cloud server most engines
  refuse; `source_errors` says which. Do not take their silence for no results.
- BuiltWith, ViewDNS, asnlookup.com and the bgp.he.net search have bot checks.
  Vigolium retries them in headless Chrome and does not solve challenges.
  `--no-browser` skips that step.

## Keys

Keys come from subfinder's and uncover's own config files, in their default
directory and in `~/.config`. `recon urls` prefers `external_harvester.api_keys`,
and `recon related` takes `VIEWDNS_API_KEY`. Never print those files; use
`vigolium recon keys`, which shows names and counts.
