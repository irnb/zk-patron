//! The private witness fed into the SP1 guest.
//!
//! Everything here is hidden by Groth16; only the values committed via
//! `sp1_zkvm::io::commit_slice` (encoded in [`crate::public_values`]) are
//! visible on chain.

use serde::{Deserialize, Serialize};

/// Public claim parameters that must match the on-chain `claim(...)` call.
/// These are *not* private, but the guest needs them as inputs because the
/// public-values commitment is built inside the proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimParams {
    pub root_id: [u8; 32],
    pub repo_set_root: [u8; 32],
    pub period_id: u64,
    pub recipient: [u8; 20],
    pub claim_index: u64,
    /// Wei amount (we use u128; reasonable upper bound for a single payout).
    pub fixed_payout_amount_wei: u128,
    pub chain_id: u64,
    pub contract_address: [u8; 20],
}

/// One entry in the DAG path. The guest hashes `raw` to recompute its OID
/// and trusts nothing in this struct otherwise.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagEntry {
    /// Raw bytes of the commit object as Git stores them (after zlib
    /// inflation, before SHA-1 hashing).
    pub raw_commit: Vec<u8>,
}

/// Optional one-hop dive from the trunk first-parent chain into a PR
/// branch via `parents[1]` of a merge commit. v1.1 supports a single dive.
///
/// Semantics: when present, the SSH commit-signature check runs on
/// `branch_path[signed_index]` instead of `path[claimed_index]`. The trunk
/// path remains a complete first-parent window from `end_head` to
/// `start_head`; the dive only adds a parallel first-parent walk inside
/// the PR branch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeDive {
    /// Index in `Witness::path` of the merge commit on the trunk that we
    /// dive from. `path[merge_index].parents.len()` must be >= 2.
    pub merge_index: u32,
    /// First-parent chain inside the PR branch, exclusive of the
    /// merge-base. `branch_path[0]`'s OID must equal
    /// `path[merge_index].parents[1]`. The first parent of the LAST
    /// entry must equal `path[trunk_join_index].oid` — i.e. the walk
    /// terminates at the merge-base, which lives on the trunk strictly
    /// older than the merge commit.
    pub branch_path: Vec<DagEntry>,
    /// Index in `branch_path` of the claimed signed commit.
    pub signed_index: u32,
    /// Index in the trunk `Witness::path` of the merge-base — the
    /// commit at which the PR branched off the trunk. The last entry
    /// in `branch_path` must have its first parent equal to
    /// `path[trunk_join_index].oid`. Constraint:
    /// `merge_index < trunk_join_index < path.len()`.
    ///
    /// This bounds the PR-introduced commit set: the eligible signed
    /// commit must live strictly between the merge-base and the
    /// PR-tip, so an old commit from the project's main-history that
    /// happens to be reachable via first-parent from `parents[1]`
    /// cannot be passed off as a fresh PR contribution.
    pub trunk_join_index: u32,
}

/// Private witness. Field naming matches PROTOCOL.md.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Witness {
    // ---- repo record + Merkle inclusion ----
    /// `keccak(HASH_DOMAIN_REPO_ID || canonical_url)`.
    pub repo_id_hash: [u8; 32],
    /// `keccak(branch_utf8)`.
    pub branch_name_hash: [u8; 32],
    /// 20-byte git SHA-1 — start of the strict DAG window (ancestor side).
    pub start_head: [u8; 20],
    /// 20-byte git SHA-1 — end of the strict DAG window (descendant side).
    pub end_head: [u8; 20],
    pub repo_salt: [u8; 32],
    pub rules_hash: [u8; 32],
    pub merkle_proof: Vec<[u8; 32]>,

    // ---- DAG path: end_head == path[0], start_head == path[N-1] ----
    pub path: Vec<DagEntry>,
    /// Index in `path` of the claimed (signed) commit. Ignored when
    /// `merge_dive` is `Some(_)` — the dive's `signed_index` selects the
    /// signed commit in that case.
    pub claimed_index: u32,

    /// Optional one-hop dive into a PR branch via `parents[1]` of a merge
    /// commit on the trunk. When `None`, behavior is identical to v1.
    #[serde(default)]
    pub merge_dive: Option<MergeDive>,

    // ---- Fresh claim signature (PEM-armored SSH signature blob) ----
    /// The signature output by `ssh-keygen -Y sign -n zk-git-claim-v1`.
    pub claim_signature_pem: String,

    // ---- Key-fingerprint signature (PEM-armored SSH signature blob) ----
    /// `ssh-keygen -Y sign -n zk-git-key-fp-v1 -f <key>` over
    /// [`crate::constants::KEY_FP_MESSAGE`]. The 64-byte raw Ed25519
    /// signature inside this blob is the unguessable secret that becomes
    /// the `key_id` mixed into the nullifier preimage.
    pub key_fingerprint_signature_pem: String,

    // ---- Public claim parameters (non-secret but needed by guest) ----
    pub claim: ClaimParams,
}
