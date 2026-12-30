#!/usr/bin/env bash
# Runs every benchmark and compares the results with the speed targets.
#
#   scripts/bench.sh          # some seconds each, for CI
#   scripts/bench.sh --full   # longer, for the numbers in docs/PERFORMANCE.md
#
# Fails if a target is missed or a benchmark breaks. Logs go to TMPDIR, which has
# to be on a real disk: a record only counts once it is there. The Python and Go
# SDKs are left out if python3 or go is missing.
set -euo pipefail
cd "$(dirname "$0")/.."

case "${1:-}" in
  "") export AGENTTAINT_BENCH_SHORT=1 ;;
  --full) unset AGENTTAINT_BENCH_SHORT ;;
  *)
    echo "usage: scripts/bench.sh [--full]" >&2
    exit 2
    ;;
esac
results=$(mktemp)
trap 'rm -f "$results"' EXIT
failed=0

# Everything is built first, so that no compiler runs beside a measurement.
cargo bench --locked --no-run --benches -p agent-os-taint-engine -p agent-os-audit-log -p agent-os-gateway
target=$(cargo metadata --locked --no-deps --format-version 1 | sed 's/.*"target_directory":"\([^"]*\)".*/\1/')
export AGENTTAINT_BIN=$target/release

run() {
  local name=$1 output status=0
  shift
  printf '\n== %s\n' "$name"
  output=$("$@") || status=$?
  printf '%s\n' "$output"
  if ! grep '^target: ' <<<"$output" >>"$results"; then
    echo "target: $name did not finish" >>"$results"
    status=1
  fi
  ((status == 0)) || failed=1
}
bench=(cargo bench --quiet --locked -p)

run argument "${bench[@]}" agent-os-taint-engine --bench argument
run policy "${bench[@]}" agent-os-gateway --bench policy
# In memory: with 64 logs on one disk, this would measure the disk.
run tenants env TMPDIR=/dev/shm "${bench[@]}" agent-os-gateway --bench tenants
run http "${bench[@]}" agent-os-gateway --bench http
run append "${bench[@]}" agent-os-audit-log --bench append
run replay "${bench[@]}" agent-os-gateway --bench replay
run sdk "${bench[@]}" agent-os-gateway --bench sdk
if command -v python3 >/dev/null; then
  run sdk-python env PYTHONPATH=sdks/python/src python3 sdks/python/benches/round_trip.py
fi
if command -v go >/dev/null; then
  run sdk-go go -C sdks/go run ./benches
fi

printf '\n== against the targets\n'
sed 's/^target: //' "$results"
exit "$failed"
