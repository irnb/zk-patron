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
| `claimed_index`        | index in `path` of the claimed signed commit (ignored when `merge_dive` is set) |
| `merge_dive`           | optional one-hop dive into a PR branch via `parents[1]` of a merge commit on the trunk; carries `merge_index`, `branch_path`, `signed_index`, and `trunk_join_index` (see below) |
| `claim_signature_pem`  | `ssh-keygen -Y sign -n zk-git-claim-v1` over `build_claim_message(...)`   |
| `key_fingerprint_signature_pem` | `ssh-keygen -Y sign -n zk-git-key-fp-v1` over `KEY_FP_MESSAGE` (deterministic per key — drives the nullifier) |

## Guest verification (in `lib/src/verify.rs`)

1. **First-parent path (trunk)** — `path[0].oid == endHead`,
   `path[N-1].oid == startHead`, and each `path[i+1].oid` is exactly
   `path[i].parents[0]` (the *first* parent). Strict — second/Nth-parent
   (merge-side) ancestry on the trunk is rejected. Cap at
   `MAX_DAG_PATH = 256`.

   **Optional `merge_dive` (PR-merge-commit one-hop dive).** GitHub's
   `git merge --no-ff` PR style creates a merge commit on the trunk
   whose `parents = [previous-trunk-tip, PR-branch-tip]`. The signed
   commits live behind `parents[1]`, which the trunk's first-parent walk
   never visits. To make those contributors eligible, the witness may
   carry an explicit `merge_dive`:

   - `merge_dive.merge_index < path.len()` and
     `path[merge_index].parents.len() >= 2`,
   - `merge_dive.branch_path` is non-empty and ≤ `MAX_DAG_PATH`,
   - `branch_path[0].oid == path[merge_index].parents[1]`,
   - each `branch_path[i+1].oid == branch_path[i].parents[0]`
     (first-parent walk **inside** the PR branch),
   - `merge_dive.signed_index < branch_path.len()`,
   - `merge_index < merge_dive.trunk_join_index < path.len()`,
   - `branch_path[N-1].parents[0] == path[trunk_join_index].oid`
     (the PR's merge-base is on the trunk within the period window).
     This bounds `branch_path` to the commits introduced by the PR
     (between merge-base and PR-tip, exclusive of the merge-base) so
     an old commit from the trunk's pre-period history cannot be
     smuggled in as a fake PR contribution.

   When `merge_dive` is present, the SSH commit-signature check (step 3)
   runs on `branch_path[signed_index]` instead of
   `path[claimed_index]`; `claimed_index` is ignored. The trunk's
   first-parent invariant is unchanged — the dive only adds a parallel
   first-parent walk inside the PR branch and never lets a second-parent
   step happen on the trunk itself. v1.1 supports a single dive; nested
   dives (PR-on-PR) are out of scope.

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
   repo_id_hash || period_id || claim_index || contract_address || chain_id)`.

## V1 constraints

- SSH **Ed25519** signed commits only.
- Default branch only (the moderator names it in the manifest).
- **Trunk first-parent only**, with one explicit exception: a single
  one-hop dive into a PR branch via `parents[1]` of a merge commit on
  the trunk (`merge_dive`, see "Guest verification"). This makes
  `git merge --no-ff` PR contributors eligible. **Squash and rebase
  merges remain out of scope** because they destroy the original commit
  signature on the default branch (squash creates a brand-new commit;
  rebase replays with new SHAs that no longer match the SSH signature).
  Multi-hop dives (PR-on-PR) are also out of scope in v1.1.
- DAG witness path cap: **256 commits** (applied to both the trunk
  `path` and the dive's `branch_path`).
- GitHub-only canonicalization.
- Local proving only (hosted proving would expose the witness).
