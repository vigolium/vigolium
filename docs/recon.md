# Recon: look a target up without touching it

`vigolium recon` asks third parties what they already know about a target. It
sends nothing to the target and stores nothing about it: no database, no project.

| Command | Answers | Sources |
|---|---|---|
| `recon subs <domain>` | subdomains | passive DNS, certificate logs, web archives, public code, search engines |
| `recon search <query>` | exposed hosts | uncover's engines: Shodan, Censys, FOFA and others |
| `recon urls <domain>` | known URLs | Wayback, Common Crawl, OTX, Arquivo, GhostArchive, urlscan, VirusTotal, IntelX |
| `recon ports <ip\|cidr>` | open ports, software, CVE ids | Shodan InternetDB |
| `recon asn <asn\|ip\|org>` | address ranges | RIPEstat, bgp.he.net, asnlookup.com, ipinfo.io, iptoasn.com |
| `recon ptr <ip\|cidr>` | hostnames addresses point back to | public DNS |
| `recon cdn <ip\|cidr\|domain>` | which addresses are a CDN, web firewall or cloud | provider ranges built in; public DNS for names |
| `recon cluster <ip\|cidr\|domain>` | addresses grouped by the AS announcing them | iptoasn.com table; public DNS for names |
| `recon related <domain\|org\|tracking-id>` | domains with a possible common owner, graded | Cert Spotter, crt.sh, BuiltWith, ViewDNS; checked in DNS and RDAP |
| `recon tenant <domain>` | sign-in tenants | Microsoft, Okta, Auth0 |
| `recon dns <domain>` | mail spoofing protection, mail and SaaS vendors | public DNS |
| `recon apps <domain>` | Android apps the site vouches for | Google Digital Asset Links |
| `recon code <text>` | public code, packages and pages containing the text | see [Code sources](#code-sources) |
| `recon web <query>` | web pages | Google, Bing, DuckDuckGo, Brave, Startpage, Mojeek, Ecosia, Yahoo, Qwant, Yandex |
| `recon keys` | which API keys were found | local config files |

`vigolium recon` on its own, and `vigolium man recon`, list every source by command
and whether it is free, has a key or still needs one. `vigolium man recon -j` has the
same list as `sources`.

Input is arguments, `-T` files, or one per line on stdin. Output is one value per
line (tab-separated for `cdn`, `cluster`, `dns` and `tenant`), so commands chain:

```bash
vigolium recon subs example.com | vigolium recon urls -
vigolium recon asn AS64500 | vigolium recon ports -
vigolium recon subs example.com | vigolium recon cdn - --exclude-cdn   # possible origin servers
```

`--format tsv` prints columns, and `-j` every field.

## Subdomain sources

Without `--sources`, `recon subs` runs the quick sources. `--all` adds the slow
ones and the ones billed per search, such as `brave`, `sherlockeye` and `tomba`:
check your plan first.

- `github` searches public code and reads each file found. Past GitHub's limit of
  1,000 results it repeats the search per language and with common words. Several
  tokens take turns.
- Keys go in `provider-config.yaml` (see [API keys](#api-keys)) under the source's name, or in
  `<NAME>_API_KEY`. `tomba` takes `<key>:<secret>`.
- Lookups that would touch the target are left out: DNS brute force, takeover and
  API endpoint checks, and services that start a scan of the domain.
  So are sources that return only email addresses, people or breaches.

## Code sources

| Looks in | Sources |
|---|---|
| code | `grepapp`, `sourcegraph`, `github` (needs a token), `gists` |
| files inside packages | `npm`, `pypi`, `chromewebstore` |
| text of pages | `huggingface`, `stackoverflow` |
| names and descriptions | `githubrepos`, `gitlab`, `bitbucket`, `codeberg`, `gitee`, `dockerhub`, `postman`, `huggingface` |

- Rows from files and pages contain the text itself: many of these services match
  loosely, and what does not contain it is dropped. The services that only know names
  are asked for the company part of a domain (`example` for `example.com`), and their
  rows have no `path`.
- Packages are downloaded and searched: 25 per `--max-pages`, up to 24 MB each and 20
  files reported per package. `source_errors` counts the ones that could not be read.
- `bitbucket` lists the workspace with that name. Bitbucket's own search and GitLab's
  code search need an account.
- `githubrepos` passes GitHub's qualifiers on: `org:example` lists an organization's
  repositories, the last pushed first.
- `code` prints what it finds. Treat leaked keys in it as secrets, and do not try them.

## Web search

`recon web` runs a query on ten engines side by side and reads their result pages: with a
plain request where that works, else in the installed Chrome, headless. `--site
pastebin.com,trello.com` runs each query once per site, and results from other sites
are dropped.

Engines refuse callers they take for programs, above all from cloud servers. Vigolium
does not solve their checks or decode addresses they hide: the engine is listed in
`source_errors`.

## Filter URLs by text

`--match-url` keeps URLs that contain a text. Wayback, Common Crawl and Arquivo search
for it on their side, so it works on sites too large to list:

```bash
vigolium recon urls notion.so trello.com --match-url example
```

## Filter URLs by capture

`recon urls` can keep only what an archive saw at a certain time, or with a certain
answer:

```bash
vigolium recon urls example.com --from 2023 --to 202406 --match-status 200,403
vigolium recon urls example.com --match-type application/json --filter-status 404
```

These look at the archived capture, not at the site today. Wayback, Common Crawl,
Arquivo and urlscan can apply them. The other sources are left out and listed in
`skipped_no_filter`.

## When a source fails

Free sources fail often. Each failure is printed on stderr and listed in
`source_errors` under `-j`. The exit status is:

| Exit | Meaning |
|---|---|
| 0 | there are results, or every source answered and had none |
| 5 | no results, and some lookups failed |
| 1 | no source answered |

## How `recon related` grades

It reads the company name from the domain's certificates (or takes `--name`),
collects candidate domains, then checks each in DNS and RDAP.

| Evidence | Meaning | Weight |
|---|---|---|
| `registrant` | same registrant company | strong |
| `owned-ns`, `owned-mx` | nameserver or mail server under the queried domain | strong |
| `shared-token` | same vendor verification record | strong |
| `org-cert` | certificate issued to the company | supporting |
| `shared-cert`, `shared-ns`, `spf-include`, `whois`, `tag:<id>` | shared certificate, nameservers, SPF, reverse WHOIS, analytics id | supporting |

`confirmed` needs two strong signals, `likely` one strong or two supporting ones,
`possible` one supporting signal. `lapsed` domains have no nameservers.

## Tracking ids

`recon related` also takes an analytics or ad identifier, such as `UA-12345678` or
`GTM-ABC123`, and lists the domains BuiltWith has seen it on. The `tag:` evidence
of a domain lookup shows which identifiers to follow.

## The AS table

`recon cluster`, and `recon asn` for a company name, read iptoasn.com's public
domain table. It is about 11 MB, downloaded once a week and kept in
`~/.cache/vigolium` (or under `$VIGOLIUM_STATE_DIR/cache`). When a download fails,
the older copy is used.

## API keys

`recon` reads the config files subfinder and uncover already use, so there is
nothing to set up. For each tool it looks in:

1. the tool's default directory: `~/Library/Application Support/<tool>` on macOS,
   `$XDG_CONFIG_HOME/<tool>` or `~/.config/<tool>` on Linux
2. `~/.config/<tool>`, on every platform

Both `provider-config.yaml` (keys) and `config.yaml` (defaults) are read. When
several files have a key for the same provider, the most recently changed file
wins; an empty entry never hides a filled one. `--provider-config <file>` reads
that file only, and so does `SUBFINDER_PROVIDER_CONFIG`. Key environment variables
such as `SHODAN_API_KEY` work as they do in the two tools.

`recon keys` lists the files and providers found, never the keys.

`recon urls` takes keys from `external_harvester.api_keys` in Vigolium's config
first, then from subfinder's files. `recon code` uses `GITHUB_TOKEN`, then
subfinder's `github` entry. `recon related` uses `VIEWDNS_API_KEY` when it is set.

## Sites with bot checks

asnlookup.com, BuiltWith, ViewDNS and the bgp.he.net search have no free API. They
are asked with a plain request first, then opened in the installed Chrome, headless.
Vigolium does not solve challenges: a page that stays blocked is reported as a
failed source after about 10 seconds, once per site and run. `--no-browser` skips the Chrome step.

## Limits to know about

- **InternetDB is free for non-commercial use only.** Commercial use needs a
  Shodan licence. It runs only when you call `recon ports` or
  `recon search -e shodan-idb`. Its CVE ids are inferred from versions.
- **`recon related` gives leads, not scope.** Customers of one agency also share
  tags and certificates. Check the evidence before testing a domain.
- **crt.sh is slow and refuses parallel requests.** It is asked one request at a
  time and retried, so `related` can take minutes and may still miss it. In `subs` the
  other sources go through a list of domains without waiting for it, but it usually
  finishes last; `--exclude-sources crtsh` skips it.
- **A run ends with its slowest source.** `subs` and `urls` print each result as it
  arrives. `--timeout` and, for `subs`, `--max-time` (one source on one domain) bound
  the wait.
- **`recon urls` thins its output** as a scan does. `--full` lifts the caps and
  reads every Common Crawl index. Without it, a domain that reached `max_urls` is
  not asked about any further, and `limits` says so.
- **`recon urls` asks once for a domain and the names below it** when both are in the
  input, so keep the parent domain in the list. Wayback Machine queries are spaced to
  stay within its limits, so a list of unrelated domains takes minutes.
- **Common Crawl blocks callers that keep asking after a refusal.** After the first
  one it is not asked again in that run, and `source_errors` says so.
- **Search engines without an API often answer with a bot check.** Baidu, Yahoo and
  keyless Mojeek then count as failed sources.
