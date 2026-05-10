# zkgit Protocol (v1)

## Roles

| Role         | Trust assumption                                                    |
| ------------ | ------------------------------------------------------------------- |
| Moderator    | A multisig that publishes manifests and toggles roots/periods/pause |
| Donor        | Sends native asset to the vault                                     |
| Contributor  | Holds an SSH Ed25519 key that signed a qualifying commit            |

## On-chain state (`ClaimVault`)

- `moderator` — multisig.
- `currentVerifier` + `programVKey` — pinned SP1 Groth16 verifier and program vkey.
- `periods[periodId] -> {start, end, fixedPayoutAmount, maxClaims, active}`
- `repoRoots[rootId] -> {repoSetRoot, periodId, manifestUrl, manifestHash, enabled}`
- `usedNullifiers[bytes32]`

## Public values committed by the SP1 guest

`PublicValuesStruct` (see [`lib/src/public_values.rs`](../lib/src/public_values.rs)):

| Field               | Type      |
| ------------------- | --------- |
| `rootId`            | `bytes32` |
| `repoSetRoot`       | `bytes32` |
| `periodId`          | `uint256` |
| `recipient`         | `address` |
| `claimIndex`        | `uint64`  |
| `fixedPayoutAmount` | `uint256` |
| `nullifier`         | `bytes32` |
| `chainId`           | `uint256` |
| `contractAddress`   | `address` |

## Private witness fed into the guest

| Field                  | What it is                                                                |
| ---------------------- | ------------------------------------------------------------------------- |
| `repo_id_hash`         | `keccak(HASH_DOMAIN_REPO_ID \|\| canonical_url)`                          |
| `branch_name_hash`     | `keccak(branch_utf8)`                                                     |
| `start_head`/`end_head`| 20-byte git SHA-1s                                                        |
| `repo_salt`            | per-record random 32 bytes                                                |
| `rules_hash`           | opaque 32-byte rule-set identifier                                        |
| `merkle_proof`         | sorted-pair Keccak Merkle path into `repoSetRoot`                         |
| `path[]`               | raw commit objects from `endHead → … → startHead` (≤ 256 entries)         |
| `claimed_index`        | index in `path` of the claimed signed commit                              |
| `claim_signature_pem`  | `ssh-keygen -Y sign -n zk-git-claim-v1` over `build_claim_message(...)`   |
| `key_fingerprint_signature_pem` | `ssh-keygen -Y sign -n zk-git-key-fp-v1` over `KEY_FP_MESSAGE` (deterministic per key — drives the nullifier) |

## Guest verification (in `lib/src/verify.rs`)

1. **First-parent path (v1)** — `path[0].oid == endHead`,
   `path[N-1].oid == startHead`, and each `path[i+1].oid` is exactly
   `path[i].parents[0]` (the *first* parent). v1 does **not** consider
   second/Nth-parent (merge-side) ancestry. Cap at `MAX_DAG_PATH = 256`.
2. **Commit OID** — recomputed as `SHA1("commit <len>\0" || raw_commit)`.
3. **SSH signature on the claimed commit** — verified against the SSHSIG
   blob extracted from the commit's `gpgsig` header (namespace `git`,
   `sha512` over the payload-without-signature).
4. **Fresh claim signature** — verified against the same Ed25519 public key
   over `build_claim_message(...)` (namespace `zk-git-claim-v1`).
5. **Key-fingerprint signature** — verified against the same Ed25519 public
   key over the fixed bytes `KEY_FP_MESSAGE` (namespace `zk-git-key-fp-v1`).
   Ed25519 is RFC 8032 deterministic, so the resulting 64-byte signature is
   a per-key secret that observers cannot brute-force from public commit
   data. Its 32-byte `key_id` =
   `keccak(HASH_DOMAIN_KEY_ID || raw_ed25519_signature)` is what feeds the
   nullifier — the public key never enters the nullifier preimage.
6. **Merkle inclusion** — leaf =
   `keccak(HASH_DOMAIN_REPO_LEAF || repo_id_hash || branch_name_hash ||
            start_head || end_head || repo_salt || rules_hash)`,
   `verify_proof(leaf, merkle_proof, repoSetRoot)`.
7. **Nullifier** — `keccak(HASH_DOMAIN_NULLIFIER || key_id ||
   repo_id_hash || period_id || contract_address || chain_id)`.
   `claim_index` is intentionally **not** mixed in: a single SSH key can
   collect at most one reward per `(repo_set, period)` because a second
   submission produces the same nullifier and reverts on `NullifierUsed`.

## V1 constraints

- SSH **Ed25519** signed commits only.
- Default branch only (the moderator names it in the manifest).
- **Strict first-parent window only.** A commit reachable only through a
  merge-side parent is not eligible.
- DAG witness path cap: **256 commits**.
- GitHub-only canonicalization.
- Local proving only (hosted proving would expose the witness).
