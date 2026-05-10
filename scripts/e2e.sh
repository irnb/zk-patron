#!/usr/bin/env bash
#
# End-to-end test against a local Anvil chain using MockSP1Verifier.
#
# Steps:
#   1. spin up anvil
#   2. deploy MockSP1Verifier and ClaimVault
#   3. donate to the vault
#   4. createOrUpdatePeriod, addRepoRoot
#   5. build a manifest from the example spec
#   6. mint a fake claim artifact with `mock-artifact`
#   7. register (vkey, publicValues, proofBytes) as valid in the mock
#   8. submit the claim with `zkgit submit` — assert balance went up
#   9. try the same claim again — assert it reverts (nullifier reuse)
#  10. write summary, teardown
#
# All artifacts (log, addresses, manifest, claim, tx receipts, summary)
# land in `scripts/runs/<UTC-timestamp>-mock/`.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

require() { command -v "$1" >/dev/null || { echo "missing $1" >&2; exit 1; }; }
require anvil
require cast
require forge
require jq

FLAVOR="mock"
# shellcheck disable=SC1091
source "$ROOT/scripts/_run_init.sh"

# --- pick ports / paths ----------------------------------------------------
ANVIL_PORT="${ANVIL_PORT:-8545}"
RPC="http://127.0.0.1:${ANVIL_PORT}"
CHAIN_ID=31337
DEPLOYER_KEY="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
DEPLOYER_ADDR="0xf39Fd6e51aad88F6F4ce6aB8827279cfFFb92266"
RECIPIENT_ADDR="0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
SP1_VKEY="0x000000000000000000000000000000000000000000000000000000000000beef"

# --- 0. build everything --------------------------------------------------
echo "==> cargo build --release (host bins)"
SP1_SKIP_BUILD=1 cargo build --release -p zkgit-host
echo "==> forge build (contracts)"
( cd contracts && forge build --skip test )

ZKGIT="$ROOT/target/release/zkgit"
MOCK="$ROOT/target/release/mock-artifact"

# --- 1. anvil --------------------------------------------------------------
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

# --- 2. deploy ------------------------------------------------------------
echo "==> deploy[verifier]: MockSP1Verifier (no constructor args)"
VERIFIER_ADDR=$( ( cd contracts && forge create src/mocks/MockSP1Verifier.sol:MockSP1Verifier \
  --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  --broadcast --json ) | jq -r .deployedTo )
echo "    -> verifier @ $VERIFIER_ADDR"

echo "==> deploy[vault]: ClaimVault(moderator, verifier, programVKey)"
echo "    moderator    = $DEPLOYER_ADDR  (anvil default account #0)"
echo "    verifier     = $VERIFIER_ADDR"
echo "    programVKey  = $SP1_VKEY  (placeholder for mock; real run uses fixture vkey)"
VAULT_ADDR=$( ( cd contracts && forge create src/ClaimVault.sol:ClaimVault \
  --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  --broadcast --json \
  --constructor-args "$DEPLOYER_ADDR" "$VERIFIER_ADDR" "$SP1_VKEY" ) | jq -r .deployedTo )
echo "    -> vault @ $VAULT_ADDR"

# --- 3. donate ------------------------------------------------------------
echo "==> donate[5 ETH] from $DEPLOYER_ADDR (anyone can donate; this is the seed pool)"
record_tx donate "$VAULT_ADDR" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  --value 5ether 'donate()'

VAULT_BAL_WEI=$(cast call "$VAULT_ADDR" --rpc-url "$RPC" 'vaultBalance()(uint256)')
echo "    vaultBalance = $VAULT_BAL_WEI"

# --- 4. period + root -----------------------------------------------------
PERIOD_ID=1
ROOT_ID="0x000000000000000000000000000000000000000000000000000000000000beef"
NOW=$(cast block latest --rpc-url "$RPC" --json | jq -r '.timestamp')
NOW=$(printf '%d\n' "$NOW")
START=$((NOW - 60))
END=$((NOW + 86400))
PAYOUT_WEI="500000000000000000"
MAX_CLAIMS=2

echo "==> moderator action: createOrUpdatePeriod"
echo "    periodId          = $PERIOD_ID"
echo "    start             = $START  (now - 60s)"
echo "    end               = $END    (24h from now)"
echo "    fixedPayoutAmount = $PAYOUT_WEI wei (0.5 ETH per claim)"
echo "    maxClaims         = $MAX_CLAIMS  (TOTAL payouts allowed in this period)"
echo "    active            = true"
record_tx period "$VAULT_ADDR" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  'createOrUpdatePeriod(uint256,uint256,uint256,uint256,uint64,bool)' \
  "$PERIOD_ID" "$START" "$END" "$PAYOUT_WEI" "$MAX_CLAIMS" true

# --- 5. manifest ----------------------------------------------------------
echo "==> building manifest"
SP1_SKIP_BUILD=1 "$ZKGIT" manifest build \
  --input examples/manifest_spec.example.json \
  --out "$RUN_DIR/manifest.json"
REPO_SET_ROOT=$(jq -r .repoSetRoot "$RUN_DIR/manifest.json")
MANIFEST_HASH="0x0000000000000000000000000000000000000000000000000000000000000000"
echo "    repoSetRoot = $REPO_SET_ROOT"

echo "==> moderator action: addRepoRoot"
echo "    rootId       = $ROOT_ID"
echo "    periodId     = $PERIOD_ID"
echo "    repoSetRoot  = $REPO_SET_ROOT"
echo "    manifestUrl  = https://example.com/manifest.json"
echo "    manifestHash = $MANIFEST_HASH"
record_tx addRoot "$VAULT_ADDR" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  'addRepoRoot(bytes32,uint256,bytes32,string,bytes32)' \
  "$ROOT_ID" "$PERIOD_ID" "$REPO_SET_ROOT" \
  "https://example.com/manifest.json" "$MANIFEST_HASH"

# --- 6. config ------------------------------------------------------------
echo "==> zkgit config"
"$ZKGIT" config --rpc-url "$RPC" --contract "$VAULT_ADDR" \
  --period-id "$PERIOD_ID" --root-id "$ROOT_ID"

# --- 7. mint fake artifact ------------------------------------------------
HIDDEN_KEY_ID="0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
REPO_ID_HASH="0xb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
PROOF_HEX="deadbeefcafebabe"

echo "==> mock-artifact (claimIndex=0)"
"$MOCK" --root-id "$ROOT_ID" --repo-set-root "$REPO_SET_ROOT" \
  --period-id "$PERIOD_ID" --recipient "$RECIPIENT_ADDR" --claim-index 0 \
  --fixed-payout-wei "$PAYOUT_WEI" --chain-id "$CHAIN_ID" --contract "$VAULT_ADDR" \
  --hidden-key-id "$HIDDEN_KEY_ID" --repo-id-hash "$REPO_ID_HASH" \
  --proof-hex "$PROOF_HEX" --out "$RUN_DIR/claim0.json"

PV0=$(jq -r .public_values "$RUN_DIR/claim0.json")
NULLIFIER=$(jq -r .nullifier "$RUN_DIR/claim0.json")

# --- 8. mock register -----------------------------------------------------
echo "==> registering (vkey,pv,proof) as valid in MockSP1Verifier"
record_tx mockRegister "$VERIFIER_ADDR" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  'setValid(bytes32,bytes,bytes,bool)' \
  "$SP1_VKEY" "$PV0" "0x$PROOF_HEX" true

# --- 9. submit ------------------------------------------------------------
echo "==> submitting claim 0"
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
echo "    OK — recipient gained $DELTA wei"

# --- 10. resubmit fails ---------------------------------------------------
echo "==> resubmitting claim 0 (expect revert: NullifierUsed)"
if ZKGIT_PRIVATE_KEY="$DEPLOYER_KEY" "$ZKGIT" submit \
     --artifact "$RUN_DIR/claim0.json" --rpc-url "$RPC" \
     --contract "$VAULT_ADDR" --private-key-env ZKGIT_PRIVATE_KEY 2>/dev/null; then
  echo "FAIL: second submit should have reverted"; exit 3
fi
echo "    OK — reverted as expected"

# --- summary --------------------------------------------------------------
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
  '{repoSetRoot: $root, nullifier: $null, programVKey: $vkey, payoutWei: $payout, mode: "MockSP1Verifier"}' \
  > "$RUN_DIR/proof_meta.json"
write_summary "✅ ALL OK"

echo
echo "==> ALL OK"
