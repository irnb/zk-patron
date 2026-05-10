#!/usr/bin/env bash
# Sourced by `e2e.sh` and `e2e_real.sh`.
#
# Sets up `RUN_DIR=scripts/runs/<UTC-timestamp>-<FLAVOR>/`, redirects
# stdout+stderr through `tee` so everything lands in `$RUN_DIR/log.txt`,
# and exposes a `record_tx` helper that captures `cast send --json` output
# into a per-transaction file.
#
# Caller must set $FLAVOR before sourcing.

: "${FLAVOR:?must set FLAVOR before sourcing _run_init.sh}"
: "${ROOT:?must set ROOT (project root) before sourcing _run_init.sh}"

TS="$(date -u +%Y%m%d-%H%M%S)"
RUN_DIR="$ROOT/scripts/runs/${TS}-${FLAVOR}"
mkdir -p "$RUN_DIR"

# Update / refresh `runs/latest` symlink.
ln -snf "${TS}-${FLAVOR}" "$ROOT/scripts/runs/latest"

LOG="$RUN_DIR/log.txt"
echo "==> run dir: $RUN_DIR (live log: $LOG)"
exec > >(tee -a "$LOG") 2>&1

export RUN_DIR

# ---- helpers --------------------------------------------------------------

# record_tx <name> <cast send args...>
# Runs `cast send --json <args>`, writes the full JSON receipt to
# $RUN_DIR/tx_<name>.json, and prints "<name>: 0x<txhash>" on stdout.
record_tx() {
  local name="$1"; shift
  local out="$RUN_DIR/tx_${name}.json"
  cast send --json "$@" > "$out"
  local tx
  tx=$(jq -r '.transactionHash' "$out")
  echo "    tx[$name]: $tx"
}

# write_summary  — call at end after all artifacts are present.
write_summary() {
  local result="$1"
  local sum="$RUN_DIR/summary.md"
  {
    echo "# zkgit e2e run — $TS UTC ($FLAVOR)"
    echo
    echo "## Result: $result"
    echo
    if [ -f "$RUN_DIR/addresses.json" ]; then
      echo "## Addresses"
      jq -r 'to_entries[] | "- **\(.key)**: \(.value)"' "$RUN_DIR/addresses.json"
      echo
    fi
    if [ -f "$RUN_DIR/proof_meta.json" ]; then
      echo "## Proof"
      jq -r 'to_entries[] | "- **\(.key)**: \(.value)"' "$RUN_DIR/proof_meta.json"
      echo
    fi
    echo "## Transactions"
    for f in "$RUN_DIR"/tx_*.json; do
      [ -e "$f" ] || continue
      local n
      n=$(basename "$f" .json | sed 's/^tx_//')
      local hash
      hash=$(jq -r '.transactionHash' "$f")
      echo "- **$n** — $hash"
    done
    echo
    echo "## Log"
    echo "Full log: \`log.txt\` ($(wc -l < "$LOG" | tr -d ' ') lines)"
  } > "$sum"
  echo "==> wrote summary $sum"
}
