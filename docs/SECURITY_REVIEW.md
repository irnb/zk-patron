# Security review checklist (v1)

| Item                                                                              | Where it's enforced                                              |
| --------------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| `maxClaims` is the **total** payout cap per period (not per-key)                  | `ClaimVault.claim` reverts `PeriodClaimCapReached` when `period.claimedCount >= period.maxClaims`; counter bumped after each success |
| Per-key replay protection within the cap                                          | `nullifier::nullifier` mixes `claim_index`, so a single contributor producing two claims with different indices yields different nullifiers |
| Public values cannot mismatch tx args                                             | `ClaimVault.claim` cross-checks every PV field before verifier   |
| Recipient is bound into the fresh signature                                       | `claim_msg::build_claim_message` includes `recipient`            |
| Recipient is bound into the proof                                                 | `verify::verify` derives PV from the witness recipient field     |
| Nullifier is unguessable to public observers (no public-key dictionary attack)    | `nullifier::nullifier` mixes `key_id = keccak(domain ‖ raw_ed25519_sig(KEY_FP_MESSAGE))`; sig requires `sk` |
| Per-key rate limit still holds                                                    | Ed25519 RFC 8032 determinism — same `sk` always yields same `key_id` |
| Nullifier mixes key id, repo id, period, claim index, contract, chain             | `nullifier::nullifier`                                           |
| Disabled roots cannot be claimed                                                  | `ClaimVault.claim` reverts `RootDisabled`                        |
| Verifier update invalidates old artifacts                                         | `setVerifier` overwrites `currentVerifier` + `programVKey`       |
| Moderator cannot withdraw donations                                               | No withdraw path exists in `ClaimVault`                          |
| Strict first-parent ancestry only                                                 | `verify::verify` requires `parents[0] == next_oid` (`NotFirstParent`) |
| Builder picks the claimant's commit (not first signer)                            | `witness_builder::pick_signed_commit(path, claimant_pubkey)`     |
| Manifest hash equals the bytes a contributor fetches                              | `save_manifest` writes compact JSON; `manifest_hash == keccak(file)` |
| Witness path cannot be unbounded                                                  | `MAX_DAG_PATH = 256` constant; CLI checks before proving         |
| Re-used nullifier reverts                                                         | `usedNullifiers` set in storage                                  |
| `claimIndex >= maxClaims` reverts                                                 | `ClaimVault.claim`                                               |
| Underfunded vault reverts                                                         | `ClaimVault.claim`                                               |
| Reentrancy on payout                                                              | "Effects then interaction" + no further state writes after call  |
| Wasted Groth16 proves on stale args                                               | `script::preflight` reads on-chain state before `prove_groth16`  |

## Audit response (2026-05-10)

| Finding                                                | Resolution |
| ------------------------------------------------------ | ---------- |
| **P1-A** Nullifier linkable via public dictionary       | Replaced public-key input with key-fingerprint Ed25519 signature (`key_id = keccak(HASH_DOMAIN_KEY_ID ‖ sig)`). Witness now carries `key_fingerprint_signature_pem`; guest verifies pubkey identity across commit/claim/kfp signatures. New regression: `lib/tests/verify_e2e.rs::fails_when_key_fingerprint_signature_uses_different_key`. |
| **P1-B** Builder returned first signed commit           | `pick_signed_commit` now takes the claimant pubkey (parsed from the claim sig) and only matches commits signed by it. |
| **P2-A** Verifier accepted DAG, builder did first-parent | Verifier narrowed to `parents[0]` (`NotFirstParent`); docs updated. New regression: `lib/tests/verify_e2e.rs::fails_when_path_goes_through_second_parent`. |
| **P2-B** `manifestHash` ≠ URL bytes                     | `save_manifest` writes canonical compact JSON; `verify_with_hash` consumes raw bytes; spec in PROTOCOL.md updated. |
| **P2 follow-up** No proving preflight                   | `host/src/preflight.rs` checks verifier set, period, root, claim index, nullifier, balance, manifest hash; opt-in via `--rpc-url` on `prove` and `prove-demo`; wired into `e2e_real.sh`. |

## Audit response (2026-05-10, second pass)

| Finding | Resolution |
| ------- | ---------- |
| **P0** real SP1 build claimed broken | Already fixed (`core/guest/Cargo.toml` at `../../lib`). `cargo metadata` resolves `zkgit-lib -> $ROOT/lib`. The reviewer's snapshot was stale. Real e2e re-confirmed end-to-end with the new path. |
| **P1** `maxClaims` did not cap total claims | Added `Period.claimedCount` (uint64); replaced per-key `claimIndex < maxClaims` check with period-wide `claimedCount < maxClaims`. New errors `PeriodClaimCapReached`. New tests `test_Revert_PeriodClaimCapReached` (cap caps total) and `test_PeriodClaimedCount_IncrementsPerSuccessfulClaim` (counter visible via getter). `claim_index` stays in the nullifier preimage so a single key can still claim multiple times until the period is exhausted. |
| Earlier ask: see deployment args + moderator actions in run logs | Shell now logs constructor args (`moderator`, `verifier`, `programVKey`) and per-call moderator action params (`createOrUpdatePeriod`, `addRepoRoot`) before each tx. Shown in `scripts/runs/<TS>-<flavor>/log.txt`. |

## Open follow-ups (post-v1)

- Rate-limit `setRepoRootEnabled(true)` re-flips to slow accidental
  re-enables of socially-flagged roots.
- Consider a moderator timelock for `setVerifier`.
- Document the ssh-keygen invocation precisely (line endings on the message
  bytes matter).
- Switch `manifest_hash` to RFC 8785 (JCS) so canonicalization survives
  struct field reorderings.
- Make `preflight` also fetch `manifestUrl` over HTTPS (currently only
  hashes a caller-supplied `local_manifest_bytes`).
- Optional: stealth recipients / relayer support to break the
  recipient-linkability and IP-leak edges.
