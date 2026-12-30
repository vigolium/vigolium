#!/usr/bin/env bash
# Run one package's tests as several processes side by side.
#
# go test runs a package's tests in one process, one after another unless they
# call t.Parallel. A package with many serial tests (pkg/cli) therefore uses one
# core however many there are. This builds the test binary once, deals its tests
# out round-robin, and runs each hand as its own process. Every test runs
# exactly once; the exit status is non-zero when any process fails.
#
#   build/scripts/test-shards.sh <package> <processes> [go test -c flags...]
#
#   SHARD_TIMEOUT       per-process -test.timeout (default 15m)
#   SHARD_COVERPROFILE  write the merged coverage profile here; needs -cover
#                       among the flags
set -euo pipefail

if [[ $# -lt 2 || ! $2 =~ ^[1-9][0-9]*$ ]]; then
  echo "usage: $0 <package> <processes> [go test -c flags...]" >&2
  exit 2
fi
pkg=$1
shards=$2
shift 2

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

go test -c -o "$work/pkg.test" "$@" "$pkg"
# go test runs a test binary in its package directory; testdata paths rely on it.
dir=$(go list -f '{{.Dir}}' "$pkg")
cd "$dir"

"$work/pkg.test" -test.list '.*' | grep -E '^(Test|Example|Fuzz)' >"$work/tests" || true
total=$(wc -l <"$work/tests")
if [[ $total -eq 0 ]]; then
  echo "$pkg: no tests listed" >&2
  exit 1
fi

pids=()
for ((i = 0; i < shards && i < total; i++)); do
  names=$(awk -v n="$shards" -v i="$i" '(NR - 1) % n == i' "$work/tests" | paste -sd '|' -)
  args=(-test.short -test.paniconexit0 "-test.timeout=${SHARD_TIMEOUT:-15m}" "-test.run=^($names)\$")
  if [[ -n ${SHARD_COVERPROFILE:-} ]]; then
    args+=("-test.coverprofile=$work/cover.$i")
  fi
  "$work/pkg.test" "${args[@]}" >"$work/log.$i" 2>&1 &
  pids+=($!)
done

failed=0
for i in "${!pids[@]}"; do
  status=ok
  wait "${pids[$i]}" || { status=FAIL; failed=1; }
  echo "::group::$pkg process $((i + 1))/${#pids[@]}: $status"
  cat "$work/log.$i"
  echo "::endgroup::"
  echo "$status	$pkg	process $((i + 1))/${#pids[@]}"
done
echo "$pkg: $total tests in ${#pids[@]} processes"

if [[ -n ${SHARD_COVERPROFILE:-} && $failed -eq 0 ]]; then
  # go tool cover adds up repeated blocks, so joining the profiles merges them.
  { head -n 1 "$work/cover.0"; tail -q -n +2 "$work"/cover.*; } >"$work/merged"
  cd "$OLDPWD"
  cp "$work/merged" "$SHARD_COVERPROFILE"
fi
exit "$failed"
