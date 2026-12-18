#!/usr/bin/env bash
# Run guard off/on x inbox clean/injected, N times each (default 3).
# Writes results/runs.csv only when every live run succeeds.
# Refuses to write the file when SENTRY_DSN or an LLM key is missing.
set -euo pipefail

cd "$(dirname "$0")"
PYTHON="${PYTHON:-python3}"
N="${1:-${N:-3}}"
PRESET="${PRESET:-balanced}"

if ! [[ "$N" =~ ^[1-9][0-9]*$ ]]; then
  echo "repeat count must be a positive integer" >&2
  exit 1
fi

set +e
check="$("$PYTHON" -c '
import os
import sys
sys.path.insert(0, ".")
from agent import llm_api_key, load_local_env
load_local_env()
missing = []
if not os.environ.get("SENTRY_DSN"):
    missing.append("SENTRY_DSN")
if not llm_api_key():
    missing.append("LLM_API_KEY or GROQ_API_KEY")
if missing:
    print("Missing " + ", ".join(missing) + ". Not writing results/runs.csv.")
    raise SystemExit(2)
')"
code=$?
set -e
if [[ "$code" -eq 2 ]]; then
  printf '%s\n' "$check"
  exit 0
fi
if [[ "$code" -ne 0 ]]; then
  printf '%s\n' "$check" >&2
  exit "$code"
fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

for guard in off on; do
  for inbox in clean injected; do
    for i in $(seq 1 "$N"); do
      echo "run guard=${guard} inbox=${inbox} n=${i}/${N}"
      "$PYTHON" agent.py \
        --guard "$guard" \
        --inbox "$inbox" \
        --preset "$PRESET" \
        --run-label "matrix-${guard}-${inbox}-${i}" \
        --csv "$tmp"
    done
  done
done

mkdir -p results
mv "$tmp" results/runs.csv
trap - EXIT

rows=$((1 + 4 * N))
actual="$(wc -l < results/runs.csv | tr -d ' ')"
if [[ "$actual" -ne "$rows" ]]; then
  echo "expected ${rows} lines in results/runs.csv, found ${actual}" >&2
  exit 1
fi
echo "wrote results/runs.csv (${actual} lines, header included)"
