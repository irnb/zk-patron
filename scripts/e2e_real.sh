#!/usr/bin/env bash
#
# End-to-end with a REAL SP1 Groth16 proof against the on-chain
# `SP1VerifierGroth16` (v5.0.0 from succinctlabs/sp1-contracts).
#
# Steps:
#   1. build host bins (re-runs SP1 Docker build if ELF stale)
#   2. extract program vkey + fixture repoSetRoot
#   3. anvil + deploy SP1VerifierGroth16 + ClaimVault(verifier, vkey)
#   4. donate, createOrUpdatePeriod, addRepoRoot
#   5. prove-demo (slow — generates real Groth16 proof with on-chain preflight)
#   6. zkgit submit; assert recipient balance went up
#   7. resubmit; assert NullifierUsed revert
#   8. write summary, teardown
#
# All artifacts land in `scripts/runs/<UTC-timestamp>-real/`.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

require() { command -v "$1" >/dev/null || { echo "missing $1" >&2; exit 1; }; }
require anvil
require cast
require forge
require jq

FLAVOR="real"
# shellcheck disable=SC1091
source "$ROOT/scripts/_run_init.sh"

ANVIL_PORT="${ANVIL_PORT:-8546}"
RPC="http://127.0.0.1:${ANVIL_PORT}"
CHAIN_ID=31337
DEPLOYER_KEY="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
DEPLOYER_ADDR="0xf39Fd6e51aad88F6F4ce6aB8827279cfFFb92266"
RECIPIENT_ADDR="0x70997970C51812dc3A010C7d01b50e0d17dc79C8"

# --- 1. build ----------------------------------------------------------------
echo "==> cargo build --release (host bins; will reuse cached SP1 ELF)"
cargo build --release -p zkgit-host
ZKGIT="$ROOT/target/release/zkgit"
PROVE_DEMO="$ROOT/target/release/prove-demo"
FIXTURE_INFO="$ROOT/target/release/fixture-info"

ELF="$ROOT/core/guest/target/elf-compilation/docker/riscv32im-succinct-zkvm-elf/release/zkgit-guest"
if [ ! -f "$ELF" ]; then
  echo "fatal: no ELF at $ELF — run \`cargo build -p zkgit-host\` (no SP1_SKIP_BUILD)" >&2
  exit 1
fi
echo "    ELF: $(ls -l "$ELF" | awk '{print $5}') bytes"

echo "==> forge build (contracts)"
( cd contracts && forge build --skip test )

# --- 2. fixture: build + dump signing key, repo, raw commits, signatures ---
echo "==> fixture-info (builds e2e fixture, derives vkey, dumps everything)"
"$FIXTURE_INFO" \
  --vkey-out "$RUN_DIR/vkey.txt" \
  --repo-set-root-out "$RUN_DIR/root.txt" \
  --dump-fixture-dir "$RUN_DIR/fixture"
SP1_VKEY=$(tr -d '\n' < "$RUN_DIR/vkey.txt")
REPO_SET_ROOT=$(tr -d '\n' < "$RUN_DIR/root.txt")

# --- 3. anvil + deploy ------------------------------------------------------
echo "==> starting anvil on :${ANVIL_PORT} (logs -> $RUN_DIR/anvil.log)"
echo "    moderator/deployer = $DEPLOYER_ADDR (anvil default account #0)"
anvil --port "$ANVIL_PORT" --chain-id "$CHAIN_ID" >"$RUN_DIR/anvil.log" 2>&1 &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do
  if cast block-number --rpc-url "$RPC" >/dev/null 2>&1; then break; fi
  sleep 0.1
done
cast block-number --rpc-url "$RPC" >/dev/null

echo "==> deploy[verifier]: SP1VerifierGroth16 v5.0.0 (no constructor args)"
echo "    contract path = contracts/lib/sp1-contracts/contracts/src/v5.0.0/SP1VerifierGroth16.sol:SP1Verifier"
VERIFIER_ADDR=$( ( cd contracts && forge create lib/sp1-contracts/contracts/src/v5.0.0/SP1VerifierGroth16.sol:SP1Verifier \
  --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  --broadcast --json ) | jq -r .deployedTo )
echo "    -> verifier @ $VERIFIER_ADDR"

echo "==> deploy[vault]: ClaimVault(moderator, verifier, programVKey)"
echo "    moderator    = $DEPLOYER_ADDR  (anvil default account #0)"
echo "    verifier     = $VERIFIER_ADDR"
echo "    programVKey  = $SP1_VKEY  (derived from the SP1 guest ELF via fixture-info)"
VAULT_ADDR=$( ( cd contracts && forge create src/ClaimVault.sol:ClaimVault \
  --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  --broadcast --json \
  --constructor-args "$DEPLOYER_ADDR" "$VERIFIER_ADDR" "$SP1_VKEY" ) | jq -r .deployedTo )
echo "    -> vault @ $VAULT_ADDR"

# --- 4. donor + moderator setup --------------------------------------------
echo "==> donate[5 ETH] from $DEPLOYER_ADDR (any address can donate; this is the seed pool)"
record_tx donate "$VAULT_ADDR" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  --value 5ether 'donate()'

PERIOD_ID=7        # must match FixtureBuilder::default()
ROOT_ID="0x1010101010101010101010101010101010101010101010101010101010101010"
PAYOUT_WEI="500000000000000000"
MAX_CLAIMS=2
NOW=$(cast block latest --rpc-url "$RPC" --json | jq -r '.timestamp')
NOW=$(printf '%d\n' "$NOW")
START=$((NOW - 60))
END=$((NOW + 86400))

echo "==> moderator action: createOrUpdatePeriod"
echo "    periodId          = $PERIOD_ID"
echo "    start             = $START  (now - 60s, so it's already open)"
echo "    end               = $END    (24h from now)"
echo "    fixedPayoutAmount = $PAYOUT_WEI wei  (0.5 ETH per claim)"
echo "    maxClaims         = $MAX_CLAIMS  (TOTAL payouts allowed in this period)"
echo "    active            = true"
record_tx period "$VAULT_ADDR" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  'createOrUpdatePeriod(uint256,uint256,uint256,uint256,uint64,bool)' \
  "$PERIOD_ID" "$START" "$END" "$PAYOUT_WEI" "$MAX_CLAIMS" true

echo "==> moderator action: addRepoRoot"
echo "    rootId       = $ROOT_ID  (must match FixtureBuilder::default().root_id)"
echo "    periodId     = $PERIOD_ID"
echo "    repoSetRoot  = $REPO_SET_ROOT  (single-leaf, computed by fixture-info)"
echo "    manifestUrl  = https://example.com/manifest.json  (placeholder; not fetched in e2e)"
echo "    manifestHash = 0x000…0  (zero — no off-chain hash check in this run)"
record_tx addRoot "$VAULT_ADDR" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  'addRepoRoot(bytes32,uint256,bytes32,string,bytes32)' \
  "$ROOT_ID" "$PERIOD_ID" "$REPO_SET_ROOT" \
  "https://example.com/manifest.json" "0x0000000000000000000000000000000000000000000000000000000000000000"

# --- 5. real Groth16 proof --------------------------------------------------
echo "==> prove-demo (REAL Groth16 proof — slow!) with on-chain preflight"
SP1_PROVER="${SP1_PROVER:-cpu}" "$PROVE_DEMO" \
  --recipient "$RECIPIENT_ADDR" --contract "$VAULT_ADDR" --chain-id "$CHAIN_ID" \
  --period-id "$PERIOD_ID" --claim-index 0 --fixed-payout-wei "$PAYOUT_WEI" \
  --root-id "$ROOT_ID" \
  --rpc-url "$RPC" \
  --out "$RUN_DIR/claim0.json" \
  --vkey-out "$RUN_DIR/vkey-after-prove.txt" \
  --repo-set-root-out "$RUN_DIR/root-after-prove.txt"

diff -q "$RUN_DIR/vkey.txt" "$RUN_DIR/vkey-after-prove.txt" \
  || { echo "FAIL: vkey drift"; exit 4; }
diff -q "$RUN_DIR/root.txt" "$RUN_DIR/root-after-prove.txt" \
  || { echo "FAIL: repoSetRoot drift"; exit 5; }

NULLIFIER=$(jq -r .nullifier "$RUN_DIR/claim0.json")

# --- 6. submit --------------------------------------------------------------
echo "==> submitting real-proof claim"
RECIPIENT_BAL_BEFORE=$(cast balance "$RECIPIENT_ADDR" --rpc-url "$RPC")
ZKGIT_PRIVATE_KEY="$DEPLOYER_KEY" "$ZKGIT" submit \
  --artifact "$RUN_DIR/claim0.json" --rpc-url "$RPC" \
  --contract "$VAULT_ADDR" --private-key-env ZKGIT_PRIVATE_KEY
RECIPIENT_BAL_AFTER=$(cast balance "$RECIPIENT_ADDR" --rpc-url "$RPC")
DELTA=$(python3 - <<EOF
print(int("$RECIPIENT_BAL_AFTER") - int("$RECIPIENT_BAL_BEFORE"))
EOF
)
[ "$DELTA" = "$PAYOUT_WEI" ] || { echo "FAIL: balance delta $DELTA != $PAYOUT_WEI"; exit 2; }
echo "    OK — recipient gained $DELTA wei (real Groth16 verified on-chain)"

# --- 7. resubmit fails ------------------------------------------------------
echo "==> resubmitting (expect NullifierUsed)"
if ZKGIT_PRIVATE_KEY="$DEPLOYER_KEY" "$ZKGIT" submit \
     --artifact "$RUN_DIR/claim0.json" --rpc-url "$RPC" \
     --contract "$VAULT_ADDR" --private-key-env ZKGIT_PRIVATE_KEY 2>/dev/null; then
  echo "FAIL: second submit should have reverted"; exit 3
fi
echo "    OK — reverted as expected"

# --- summary ---------------------------------------------------------------
jq -n \
  --arg anvil "$RPC" \
  --arg chain "$CHAIN_ID" \
  --arg vault "$VAULT_ADDR" \
  --arg verifier "$VERIFIER_ADDR" \
  --arg moderator "$DEPLOYER_ADDR" \
  --arg recipient "$RECIPIENT_ADDR" \
  '{anvil: $anvil, chainId: $chain, vault: $vault, verifier: $verifier, moderator: $moderator, recipient: $recipient}' \
  > "$RUN_DIR/addresses.json"
jq -n \
  --arg root "$REPO_SET_ROOT" \
  --arg null "$NULLIFIER" \
  --arg vkey "$SP1_VKEY" \
  --arg payout "$PAYOUT_WEI" \
  '{repoSetRoot: $root, nullifier: $null, programVKey: $vkey, payoutWei: $payout, mode: "REAL Groth16 (SP1VerifierGroth16 v5.0.0)"}' \
  > "$RUN_DIR/proof_meta.json"
write_summary "✅ ALL OK (REAL GROTH16)"

echo
echo "==> ALL OK (REAL GROTH16)"
