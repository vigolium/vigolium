# Passive recon: `vigolium recon`

Asks third parties about a target. Nothing is sent to the target, and nothing is
stored: no database, no project. Arguments, `-T` files, or stdin (`-`).

| Goal | Command |
|---|---|
| Subdomains | `vigolium recon subs target.example` |
| Exposed hosts from search engines (needs a key) | `vigolium recon search 'ssl:"Example Inc"'` |
| Known URLs | `vigolium recon urls target.example` (`--full` lifts the caps) |
| Open ports seen by Shodan InternetDB | `vigolium recon ports 192.0.2.0/24` |
| Address ranges of an AS, address or organization | `vigolium recon asn AS64500` |
| Domains with a possible common owner | `vigolium recon related target.example` |
| Public code that mentions a text | `vigolium recon code target.example` |
| API keys found (names only) | `vigolium recon keys` |

```bash
vigolium recon subs target.example | vigolium recon urls -
vigolium recon subs target.example -j
```

## Reading the result

- Plain output is one value per line. `-j` items also carry the source of each
  value; the envelope adds `queries`, `sources`, `skipped_no_key` and
  `source_errors` (`[{source, query?, error}]`).
- Check `source_errors` before concluding that something does not exist.
- Exit 0: results, or every source answered with none. Exit 5: no results and
  some sources failed. Exit 1: no source answered.

## Cautions

- The results are not scope. `related` and an organization search in `asn` match
  loosely: check `evidence` and `org`, and confirm scope before sending traffic.
- `recon search` spends the engine's credits. Without `-e` it uses the engine in
  uncover's config, else shodan; `-e all` asks every engine with a key.
- InternetDB (`recon ports`) is free for non-commercial use only, and its CVE ids
  are inferred from versions, not verified.
- grep.app, ViewDNS, asnlookup.com and the bgp.he.net search have bot checks.
  Vigolium retries them in headless Chrome and does not solve challenges.

Keys come from subfinder's and uncover's own config files. Never print those
files; use `recon keys`.
