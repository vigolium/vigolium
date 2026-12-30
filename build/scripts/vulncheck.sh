#!/usr/bin/env bash
# Report known vulnerabilities in the code the vigolium binary contains.
#
#   build/scripts/vulncheck.sh <binary built without -s -w>
#
# govulncheck reads the binary, not the source: in source mode it builds a call
# graph of the whole dependency tree, which needs more than the 16 GB a GitHub
# runner has, so the job was killed before it reported anything. Binary mode
# checks the functions the linker kept. It cannot tell whether a kept function
# is ever called, so it reports the same findings or more.
#
# Exits non-zero for a finding that is not accepted below, and for an accepted
# one that has since got a fixed version.
set -euo pipefail

# Advisories with no fixed version, one "ID reason" per line.
accepted='
GO-2026-5932 golang.org/x/crypto/openpgp is unmaintained and has no fixed version; nuclei imports it through go-github v30
'

if [[ $# -ne 1 ]]; then
  echo "usage: $0 <binary>" >&2
  exit 2
fi

report=$(mktemp)
trap 'rm -f "$report"' EXIT
# -format json exits 0 with findings, so a non-zero status is a failed scan.
govulncheck ${VULN_DB:+-db="$VULN_DB"} -mode=binary -format json "$1" >"$report"

# One line per advisory with a vulnerable function in the binary: id, module,
# version found, fixed version or "none".
findings=$(jq -rs '
  [.[].finding // empty | select(.trace[0].function)]
  | group_by([.osv, .trace[0].module])[]
  | [.[0].osv, .[0].trace[0].module, .[0].trace[0].version, (.[0].fixed_version // "none")]
  | @tsv' "$report")

failed=0
while IFS=$'\t' read -r id module version fixed; do
  [[ -n $id ]] || continue
  reason=$(awk -v id="$id" '$1 == id { sub(/^[^ ]+ /, ""); print }' <<<"$accepted")
  if [[ -n $reason && $fixed == none ]]; then
    echo "accepted: $id $module@$version: $reason"
  else
    echo "::error::$id affects $module@$version (fixed in: $fixed), see https://pkg.go.dev/vuln/$id"
    failed=1
  fi
done <<<"$findings"

[[ $failed -eq 0 ]] && echo "No vulnerable functions beyond the accepted advisories."
exit "$failed"
