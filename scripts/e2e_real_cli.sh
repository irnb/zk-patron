#!/usr/bin/env bash
#
# End-to-end against the FULL contributor CLI path.
#
# Unlike e2e.sh (mock-artifact bypass) and e2e_real.sh (prove-demo
# in-memory FixtureBuilder bypass), this script exercises every CLI
# surface a real contributor uses:
#
#   1.  ssh-keygen generates a fresh Ed25519 keypair on disk
#   2.  git init + 3 SSH-signed-commit-history (only mid is signed)
#   3.  zkgit manifest build              (real spec -> real manifest)
#   4.  zkgit prepare-claim               (emit canonical claim + key-fp messages)
#   5.  ssh-keygen -Y sign                (real SSHSIG over the messages)
#   6.  zkgit prove --manifest --repo     (witness from real repo + real sigs)
#   7.  zkgit submit                      (real on-chain claim() call)
#
# The on-chain side uses MockSP1Verifier + SP1_PROVER=mock so the proof
# step takes seconds. The real Groth16 proving stack itself is still
# covered by scripts/e2e_real.sh.
#
# Steps:
#   0.  build host bins (uses cached SP1 ELF; first run requires Docker
#       and a working SP1 toolchain — see README "Build & test")
#   1.  generate ed25519 keypair under $RUN_DIR/key{,.pub}
#   2.  init real git repo at $RUN_DIR/repo with start / mid (signed) / end
#   3.  extract the SP1 program vkey via fixture-info (vkey is a function
#       of the ELF, not the witness — fixture-info's witness is unused here)
#   4.  spin up anvil
#   5.  deploy MockSP1Verifier + ClaimVault(moderator, verifier, vkey)
#   6.  donate, createOrUpdatePeriod, addRepoRoot
#   7.  zkgit manifest build               -> repoSetRoot
#   8.  zkgit prepare-claim                -> claim.msg + keyfp.msg
#   9.  ssh-keygen -Y sign  (claim and key-fp namespaces)
#  10.  SP1_PROVER=mock zkgit prove        -> claim0.json
#  11.  setValid(vkey, pv, proofBytes) on the mock verifier
#  12.  zkgit submit                       -> assert recipient balance grew
#  13.  resubmit                           -> assert revert (NullifierUsed)
#  14.  write summary, teardown
#
# All artifacts land in `scripts/runs/<UTC-timestamp>-real-cli/`.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

require() { command -v "$1" >/dev/null || { echo "missing $1" >&2; exit 1; }; }
require anvil
require cast
require forge
require jq
require git
require ssh-keygen
require python3

FLAVOR="real-cli"
# shellcheck disable=SC1091
source "$ROOT/scripts/_run_init.sh"

# --- pick ports / paths ----------------------------------------------------
ANVIL_PORT="${ANVIL_PORT:-8547}"
RPC="http://127.0.0.1:${ANVIL_PORT}"
CHAIN_ID=31337
DEPLOYER_KEY="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
DEPLOYER_ADDR="0xf39Fd6e51aad88F6F4ce6aB8827279cfFFb92266"
RECIPIENT_ADDR="0x70997970C51812dc3A010C7d01b50e0d17dc79C8"

# Stable arbitrary values that match the manifest spec we'll emit.
PERIOD_ID=7
ROOT_ID="0x1010101010101010101010101010101010101010101010101010101010101010"
REPO_SALT_HEX="0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
RULES_HASH_HEX="0xc1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
PAYOUT_WEI="500000000000000000"
MAX_CLAIMS=2

# --- 0. build everything ---------------------------------------------------
echo "==> cargo build --release (host bins; reuses cached SP1 ELF if present)"
echo "    NOTE: first run requires Docker + a working SP1 toolchain."
cargo build --release -p zkgit-host

ZKGIT="$ROOT/target/release/zkgit"
FIXTURE_INFO="$ROOT/target/release/fixture-info"

ELF="$ROOT/core/guest/target/elf-compilation/docker/riscv32im-succinct-zkvm-elf/release/zkgit-guest"
if [ ! -f "$ELF" ]; then
  echo "fatal: SP1 guest ELF not found at $ELF" >&2
  echo "       run \`cargo build -p zkgit-host\` (without SP1_SKIP_BUILD) first." >&2
  exit 1
fi
echo "    ELF: $(ls -l "$ELF" | awk '{print $5}') bytes"

echo "==> forge build (contracts)"
( cd contracts && forge build --skip test )

# --- 1. fresh ed25519 keypair on disk --------------------------------------
KEY="$RUN_DIR/key"
echo "==> generating fresh ed25519 keypair: $KEY{,.pub}"
ssh-keygen -t ed25519 -N '' -C zkgit-e2e -f "$KEY" >/dev/null
chmod 600 "$KEY"
echo "    pubkey: $(cat "$KEY.pub")"

# --- 2. real git repo with start / mid (signed) / end ----------------------
REPO_DIR="$RUN_DIR/repo"
echo "==> initializing real git repo at $REPO_DIR"
mkdir -p "$REPO_DIR"
git -C "$REPO_DIR" init -q -b main
git -C "$REPO_DIR" config user.name "ZkGit E2E"
git -C "$REPO_DIR" config user.email "e2e@example.invalid"
git -C "$REPO_DIR" config gpg.format ssh
git -C "$REPO_DIR" config user.signingkey "$KEY.pub"
# Don't auto-sign — we sign exactly one commit (mid) explicitly.
git -C "$REPO_DIR" config commit.gpgsign false

# Authoring time pinned for determinism (not strictly required).
export GIT_AUTHOR_DATE="2026-05-10T00:00:00Z"
export GIT_COMMITTER_DATE="2026-05-10T00:00:00Z"

echo "==> commit[start]: empty, unsigned"
git -C "$REPO_DIR" commit -q --allow-empty --no-gpg-sign -m "start"
START_HEAD_HEX="0x$(git -C "$REPO_DIR" rev-parse HEAD)"
echo "    start HEAD = $START_HEAD_HEX"

echo "==> commit[mid]: empty, SSH-signed (the eligible commit)"
git -C "$REPO_DIR" commit -q --allow-empty -S -m "middle"
MID_HEAD_HEX="0x$(git -C "$REPO_DIR" rev-parse HEAD)"
echo "    mid HEAD   = $MID_HEAD_HEX"

echo "==> commit[end]: empty, unsigned"
git -C "$REPO_DIR" commit -q --allow-empty --no-gpg-sign -m "end"
END_HEAD_HEX="0x$(git -C "$REPO_DIR" rev-parse HEAD)"
echo "    end HEAD   = $END_HEAD_HEX"

unset GIT_AUTHOR_DATE GIT_COMMITTER_DATE

# Sanity: confirm mid actually carries an SSH gpgsig header.
if ! git -C "$REPO_DIR" cat-file -p "${MID_HEAD_HEX#0x}" | grep -q "BEGIN SSH SIGNATURE"; then
  echo "fatal: mid commit is not SSH-signed; check git config gpg.format ssh" >&2
  exit 1
fi
echo "    mid is SSH-signed (gpgsig header present)"

# --- 3. SP1 vkey -----------------------------------------------------------
# fixture-info computes the program vkey by running ProverClient::setup() on
# the same ELF that `zkgit prove` will use. The fixture's witness is irrelevant
# here; we only consume the vkey output.
echo "==> extracting SP1 program vkey (via fixture-info)"
"$FIXTURE_INFO" \
  --vkey-out "$RUN_DIR/vkey.txt" \
  --repo-set-root-out "$RUN_DIR/fixture-root.txt"
SP1_VKEY=$(tr -d '\n' < "$RUN_DIR/vkey.txt")
echo "    program vkey = $SP1_VKEY"

# --- 4. anvil --------------------------------------------------------------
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

# --- 5. deploy -------------------------------------------------------------
echo "==> deploy[verifier]: MockSP1Verifier (no constructor args)"
VERIFIER_ADDR=$( ( cd contracts && forge create src/mocks/MockSP1Verifier.sol:MockSP1Verifier \
  --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  --broadcast --json ) | jq -r .deployedTo )
echo "    -> verifier @ $VERIFIER_ADDR"

echo "==> deploy[vault]: ClaimVault(moderator, verifier, programVKey)"
echo "    moderator    = $DEPLOYER_ADDR  (anvil default account #0)"
echo "    verifier     = $VERIFIER_ADDR"
echo "    programVKey  = $SP1_VKEY  (real SP1 program vkey from the guest ELF)"
VAULT_ADDR=$( ( cd contracts && forge create src/ClaimVault.sol:ClaimVault \
  --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  --broadcast --json \
  --constructor-args "$DEPLOYER_ADDR" "$VERIFIER_ADDR" "$SP1_VKEY" ) | jq -r .deployedTo )
echo "    -> vault @ $VAULT_ADDR"

# --- 6. donate + period ----------------------------------------------------
echo "==> donate[5 ETH] from $DEPLOYER_ADDR (any address can donate; this is the seed pool)"
record_tx donate "$VAULT_ADDR" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  --value 5ether 'donate()'

VAULT_BAL_WEI=$(cast call "$VAULT_ADDR" --rpc-url "$RPC" 'vaultBalance()(uint256)')
echo "    vaultBalance = $VAULT_BAL_WEI"

NOW=$(cast block latest --rpc-url "$RPC" --json | jq -r '.timestamp')
NOW=$(printf '%d\n' "$NOW")
START=$((NOW - 60))
END=$((NOW + 86400))

echo "==> moderator action: createOrUpdatePeriod"
echo "    periodId          = $PERIOD_ID"
echo "    start             = $START  (now - 60s)"
echo "    end               = $END    (24h from now)"
echo "    fixedPayoutAmount = $PAYOUT_WEI wei (0.5 ETH per claim)"
echo "    maxClaims         = $MAX_CLAIMS"
echo "    active            = true"
record_tx period "$VAULT_ADDR" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  'createOrUpdatePeriod(uint256,uint256,uint256,uint256,uint64,bool)' \
  "$PERIOD_ID" "$START" "$END" "$PAYOUT_WEI" "$MAX_CLAIMS" true

# --- 7. manifest -----------------------------------------------------------
SPEC_PATH="$RUN_DIR/manifest_spec.json"
MANIFEST_PATH="$RUN_DIR/manifest.json"
echo "==> writing manifest spec: $SPEC_PATH"
jq -n \
  --arg root_id_hex "$ROOT_ID" \
  --argjson period_id "$PERIOD_ID" \
  --arg generated_at "2026-05-10T00:00:00Z" \
  --arg start_head "$START_HEAD_HEX" \
  --arg end_head "$END_HEAD_HEX" \
  --arg salt "$REPO_SALT_HEX" \
  --arg rules "$RULES_HASH_HEX" \
  '{
     root_id_hex: $root_id_hex,
     period_id: $period_id,
     generated_at: $generated_at,
     repos: [{
       original_url: "https://github.com/example/sample",
       branch: "main",
       start_head_hex: $start_head,
       end_head_hex: $end_head,
       repo_salt_hex: $salt,
       rules_hash_hex: $rules
     }]
   }' > "$SPEC_PATH"

echo "==> zkgit manifest build"
SP1_SKIP_BUILD=1 "$ZKGIT" manifest build \
  --input "$SPEC_PATH" --out "$MANIFEST_PATH"
REPO_SET_ROOT=$(jq -r .repoSetRoot "$MANIFEST_PATH")
MANIFEST_HASH="0x0000000000000000000000000000000000000000000000000000000000000000"
echo "    repoSetRoot = $REPO_SET_ROOT"

echo "==> moderator action: addRepoRoot"
echo "    rootId       = $ROOT_ID"
echo "    periodId     = $PERIOD_ID"
echo "    repoSetRoot  = $REPO_SET_ROOT  (computed by zkgit manifest build)"
echo "    manifestUrl  = https://example.com/manifest.json  (placeholder)"
echo "    manifestHash = $MANIFEST_HASH  (zero — no off-chain hash check in this run)"
record_tx addRoot "$VAULT_ADDR" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  'addRepoRoot(bytes32,uint256,bytes32,string,bytes32)' \
  "$ROOT_ID" "$PERIOD_ID" "$REPO_SET_ROOT" \
  "https://example.com/manifest.json" "$MANIFEST_HASH"

# --- 8. prepare-claim ------------------------------------------------------
CLAIM_INDEX=0
CLAIM_MSG="$RUN_DIR/claim.msg"
KEYFP_MSG="$RUN_DIR/keyfp.msg"
echo "==> zkgit prepare-claim (canonical claim-message + key-fp message bytes)"
SP1_SKIP_BUILD=1 "$ZKGIT" prepare-claim \
  --root-id "$ROOT_ID" --period-id "$PERIOD_ID" \
  --recipient "$RECIPIENT_ADDR" --claim-index "$CLAIM_INDEX" \
  --chain-id "$CHAIN_ID" --contract "$VAULT_ADDR" \
  --fixed-payout-wei "$PAYOUT_WEI" \
  --out "$CLAIM_MSG" --key-fp-out "$KEYFP_MSG"

# --- 9. ssh-keygen -Y sign -------------------------------------------------
echo "==> ssh-keygen -Y sign  (namespace zk-git-claim-v1) over $CLAIM_MSG"
ssh-keygen -Y sign -n zk-git-claim-v1 -f "$KEY" "$CLAIM_MSG" >/dev/null
[ -f "$CLAIM_MSG.sig" ] || { echo "fatal: ssh-keygen did not produce $CLAIM_MSG.sig"; exit 1; }

echo "==> ssh-keygen -Y sign  (namespace zk-git-key-fp-v1) over $KEYFP_MSG"
ssh-keygen -Y sign -n zk-git-key-fp-v1 -f "$KEY" "$KEYFP_MSG" >/dev/null
[ -f "$KEYFP_MSG.sig" ] || { echo "fatal: ssh-keygen did not produce $KEYFP_MSG.sig"; exit 1; }

# --- 10. prove (mock) ------------------------------------------------------
echo "==> SP1_PROVER=mock zkgit prove --manifest --repo (real witness; mock prover)"
SP1_PROVER=mock SP1_SKIP_BUILD=1 "$ZKGIT" prove \
  --manifest "$MANIFEST_PATH" --repo "$REPO_DIR" --index 0 \
  --recipient "$RECIPIENT_ADDR" \
  --root-id "$ROOT_ID" --period-id "$PERIOD_ID" --claim-index "$CLAIM_INDEX" \
  --chain-id "$CHAIN_ID" --contract "$VAULT_ADDR" \
  --fixed-payout-wei "$PAYOUT_WEI" \
  --claim-sig "$CLAIM_MSG.sig" --key-fp-sig "$KEYFP_MSG.sig" \
  --rpc-url "$RPC" \
  --out "$RUN_DIR/claim0.json"

PV0=$(jq -r .public_values "$RUN_DIR/claim0.json")
PROOF0=$(jq -r .proof "$RUN_DIR/claim0.json")
NULLIFIER=$(jq -r .nullifier "$RUN_DIR/claim0.json")
echo "    nullifier = $NULLIFIER"

# --- 11. mock register -----------------------------------------------------
echo "==> registering (vkey, publicValues, proofBytes) as valid in MockSP1Verifier"
record_tx mockRegister "$VERIFIER_ADDR" --rpc-url "$RPC" --private-key "$DEPLOYER_KEY" \
  'setValid(bytes32,bytes,bytes,bool)' \
  "$SP1_VKEY" "$PV0" "$PROOF0" true

# --- 12. submit ------------------------------------------------------------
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
echo "    OK — recipient gained $DELTA wei (real CLI path verified end-to-end)"

# --- 13. resubmit fails ----------------------------------------------------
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
  --arg start "$START_HEAD_HEX" \
  --arg mid "$MID_HEAD_HEX" \
  --arg end "$END_HEAD_HEX" \
  '{repoSetRoot: $root, nullifier: $null, programVKey: $vkey, payoutWei: $payout, startHead: $start, midHead: $mid, endHead: $end, mode: "MockSP1Verifier + SP1_PROVER=mock (full CLI path)"}' \
  > "$RUN_DIR/proof_meta.json"
write_summary "OK"

echo
echo "==> ALL OK (REAL CLI PATH)"
