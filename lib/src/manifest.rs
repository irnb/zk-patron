//! Repo manifest schema and leaf hashing.
//!
//! A manifest is a JSON document published by the moderator. The
//! `repoSetRoot` it commits to is the OpenZeppelin sorted-pair Keccak Merkle
//! root over the per-repo leaf hashes.
//!
//! Leaf preimage (concatenated):
//!
//! ```text
//! HASH_DOMAIN_REPO_LEAF
//! repoIdHash         (32) — keccak(HASH_DOMAIN_REPO_ID || canonicalUrl)
//! branchNameHash     (32) — keccak(branch_utf8)
//! startHead          (20) — git sha1
//! endHead            (20) — git sha1
//! repoSalt           (32) — random per-record salt
//! rulesHash          (32) — opaque rule-set identifier
//! ```
//!
//! Leaf = `keccak(preimage)`.

use serde::{Deserialize, Serialize};

use crate::{
    canonical::{canonicalize_github_url, repo_id_hash, CanonicalError},
    constants::HASH_DOMAIN_REPO_LEAF,
    hashing::{keccak, keccak_many},
    merkle::{build_proof, build_root},
};

/// On-disk manifest produced by the moderator. `repoSetRoot` is signed (in
/// effect) by the on-chain `addRepoRoot` call.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    /// 32-byte root id (hex with `0x` prefix). Chosen by moderator; opaque.
    #[serde(rename = "rootId")]
    pub root_id_hex: String,
    /// Period id this manifest belongs to.
    #[serde(rename = "periodId")]
    pub period_id: u64,
    /// 32-byte sorted-pair Keccak Merkle root over `repos[].leaf`.
    #[serde(rename = "repoSetRoot")]
    pub repo_set_root_hex: String,
    /// ISO-8601 timestamp of generation. Informational only.
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub repos: Vec<RepoRecord>,
}

/// A single repo entry in the manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepoRecord {
    /// The original URL the moderator wrote down. Stored for display only;
    /// hashing always uses the canonical form.
    #[serde(rename = "originalUrl")]
    pub original_url: String,
    /// Result of [`canonicalize_github_url`].
    #[serde(rename = "canonicalUrl")]
    pub canonical_url: String,
    /// `keccak(HASH_DOMAIN_REPO_ID || canonicalUrl)` — hex `0x..`
    #[serde(rename = "repoIdHash")]
    pub repo_id_hash_hex: String,
    /// Branch name (e.g. `main`).
    pub branch: String,
    /// `keccak(branch_utf8)` — hex `0x..`
    #[serde(rename = "branchNameHash")]
    pub branch_name_hash_hex: String,
    /// 20-byte git SHA-1 — hex `0x..`
    #[serde(rename = "startHead")]
    pub start_head_hex: String,
    /// 20-byte git SHA-1 — hex `0x..`
    #[serde(rename = "endHead")]
    pub end_head_hex: String,
    /// 32-byte salt — hex `0x..`. Per-record random; defends against guess
    /// attacks given the leaked-leaf assumption.
    #[serde(rename = "repoSalt")]
    pub repo_salt_hex: String,
    /// Opaque rule-set hash — hex `0x..`. v1 leaves this freeform.
    #[serde(rename = "rulesHash")]
    pub rules_hash_hex: String,
    /// Computed leaf for convenience (matches [`compute_leaf`]).
    #[serde(rename = "leaf")]
    pub leaf_hex: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("hex decode error in {field}: {source}")]
    BadHex { field: &'static str, source: hex::FromHexError },
    #[error("wrong length for {field}: expected {expected} bytes")]
    BadLength { field: &'static str, expected: usize },
    #[error(transparent)]
    Canonical(#[from] CanonicalError),
    #[error("computed root {computed} does not match manifest root {declared}")]
    RootMismatch { computed: String, declared: String },
    #[error("computed leaf for repo `{canonical}` does not match record")]
    LeafMismatch { canonical: String },
}

/// Strip an optional `0x`/`0X` prefix and decode hex.
fn hex_decode_strict(field: &'static str, s: &str, expected_len: usize) -> Result<Vec<u8>, ManifestError> {
    let stripped = s.trim_start_matches("0x").trim_start_matches("0X");
    let bytes = hex::decode(stripped).map_err(|e| ManifestError::BadHex { field, source: e })?;
    if bytes.len() != expected_len {
        return Err(ManifestError::BadLength { field, expected: expected_len });
    }
    Ok(bytes)
}

pub fn hex32(bytes: &[u8; 32]) -> String { format!("0x{}", hex::encode(bytes)) }
pub fn hex20(bytes: &[u8; 20]) -> String { format!("0x{}", hex::encode(bytes)) }

/// Compute the leaf for a repo record from raw fields.
pub fn compute_leaf(
    repo_id_hash: &[u8; 32],
    branch_name_hash: &[u8; 32],
    start_head: &[u8; 20],
    end_head: &[u8; 20],
    repo_salt: &[u8; 32],
    rules_hash: &[u8; 32],
) -> [u8; 32] {
    keccak_many(&[
        HASH_DOMAIN_REPO_LEAF,
        repo_id_hash,
        branch_name_hash,
        start_head,
        end_head,
        repo_salt,
        rules_hash,
    ])
}

/// Compute leaf from a `RepoRecord`. Verifies all hex fields and the
/// canonical URL.
pub fn record_leaf(record: &RepoRecord) -> Result<[u8; 32], ManifestError> {
    // Verify canonicalization is consistent.
    let canonical = canonicalize_github_url(&record.original_url)?;
    if canonical != record.canonical_url {
        return Err(ManifestError::Canonical(CanonicalError::Malformed(record.original_url.clone())));
    }
    let computed_id = repo_id_hash(&canonical);
    let stated_id: [u8; 32] = hex_decode_strict("repoIdHash", &record.repo_id_hash_hex, 32)?
        .try_into().expect("len checked");
    if computed_id != stated_id {
        return Err(ManifestError::LeafMismatch { canonical: canonical.clone() });
    }

    let branch_hash_calc = keccak(record.branch.as_bytes());
    let branch_hash_stated: [u8; 32] = hex_decode_strict("branchNameHash", &record.branch_name_hash_hex, 32)?
        .try_into().expect("len checked");
    if branch_hash_calc != branch_hash_stated {
        return Err(ManifestError::LeafMismatch { canonical: canonical.clone() });
    }

    let start: [u8; 20] = hex_decode_strict("startHead", &record.start_head_hex, 20)?.try_into().expect("len checked");
    let end:   [u8; 20] = hex_decode_strict("endHead",   &record.end_head_hex,   20)?.try_into().expect("len checked");
    let salt:  [u8; 32] = hex_decode_strict("repoSalt",  &record.repo_salt_hex,  32)?.try_into().expect("len checked");
    let rules: [u8; 32] = hex_decode_strict("rulesHash", &record.rules_hash_hex, 32)?.try_into().expect("len checked");

    let leaf = compute_leaf(&computed_id, &branch_hash_calc, &start, &end, &salt, &rules);
    let stated_leaf: [u8; 32] = hex_decode_strict("leaf", &record.leaf_hex, 32)?.try_into().expect("len checked");
    if leaf != stated_leaf {
        return Err(ManifestError::LeafMismatch { canonical });
    }
    Ok(leaf)
}

/// Recompute the manifest's `repoSetRoot` from the records and check it
/// matches the declared root. Returns the recomputed root.
pub fn verify_manifest(manifest: &Manifest) -> Result<[u8; 32], ManifestError> {
    let mut leaves = Vec::with_capacity(manifest.repos.len());
    for record in &manifest.repos {
        leaves.push(record_leaf(record)?);
    }
    let computed = build_root(&leaves);
    let declared: [u8; 32] = hex_decode_strict("repoSetRoot", &manifest.repo_set_root_hex, 32)?
        .try_into().expect("len checked");
    if computed != declared {
        return Err(ManifestError::RootMismatch {
            computed: hex32(&computed),
            declared: hex32(&declared),
        });
    }
    Ok(computed)
}

/// Build a Merkle inclusion proof for the repo at `index` in the manifest.
pub fn build_inclusion_proof(manifest: &Manifest, index: usize) -> Result<Vec<[u8; 32]>, ManifestError> {
    let mut leaves = Vec::with_capacity(manifest.repos.len());
    for record in &manifest.repos {
        leaves.push(record_leaf(record)?);
    }
    Ok(build_proof(&leaves, index))
}

/// Inputs to [`build_manifest`].
#[derive(Debug, Clone)]
pub struct RepoInput {
    pub original_url: String,
    pub branch: String,
    pub start_head: [u8; 20],
    pub end_head: [u8; 20],
    pub repo_salt: [u8; 32],
    pub rules_hash: [u8; 32],
}

/// Off-chain manifest builder. Returns the manifest with `repoSetRoot` set.
pub fn build_manifest(
    root_id: [u8; 32],
    period_id: u64,
    generated_at: String,
    repos: Vec<RepoInput>,
) -> Result<Manifest, ManifestError> {
    let mut records = Vec::with_capacity(repos.len());
    let mut leaves  = Vec::with_capacity(repos.len());
    for r in repos {
        let canonical = canonicalize_github_url(&r.original_url)?;
        let id_hash = repo_id_hash(&canonical);
        let branch_hash = keccak(r.branch.as_bytes());
        let leaf = compute_leaf(&id_hash, &branch_hash, &r.start_head, &r.end_head, &r.repo_salt, &r.rules_hash);
        records.push(RepoRecord {
            original_url: r.original_url,
            canonical_url: canonical,
            repo_id_hash_hex: hex32(&id_hash),
            branch: r.branch,
            branch_name_hash_hex: hex32(&branch_hash),
            start_head_hex: hex20(&r.start_head),
            end_head_hex: hex20(&r.end_head),
            repo_salt_hex: hex32(&r.repo_salt),
            rules_hash_hex: hex32(&r.rules_hash),
            leaf_hex: hex32(&leaf),
        });
        leaves.push(leaf);
    }
    let root = build_root(&leaves);
    Ok(Manifest {
        root_id_hex: hex32(&root_id),
        period_id,
        repo_set_root_hex: hex32(&root),
        generated_at,
        repos: records,
    })
}

/// `manifestHash` posted on-chain: `keccak256` of the **canonical compact
/// JSON serialization** of the manifest.
///
/// Field order is the declaration order of [`Manifest`] / [`RepoRecord`],
/// which is stable as long as those structs are not reordered. Callers
/// publishing a manifest must serve the bytes produced by
/// [`canonical_json`] (or `script::manifest_io::save_manifest`) so that
/// downstream `keccak256(fetched_bytes) == manifestHash`.
///
/// Note: this is *not* RFC 8785 JCS — it is a serde-derive determinism
/// contract scoped to this crate. Switching to JCS is future work.
pub fn manifest_hash(manifest: &Manifest) -> [u8; 32] {
    keccak(&canonical_json(manifest))
}

/// The canonical compact JSON bytes corresponding to [`manifest_hash`].
pub fn canonical_json(manifest: &Manifest) -> Vec<u8> {
    serde_json::to_vec(manifest).expect("serializing manifest")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn salt(b: u8) -> [u8; 32] { [b; 32] }

    #[test]
    fn build_and_verify() {
        let m = build_manifest(
            [1u8; 32],
            7,
            "2026-05-09T00:00:00Z".to_string(),
            vec![
                RepoInput {
                    original_url: "https://github.com/foo/bar".into(),
                    branch: "main".into(),
                    start_head: [0u8; 20],
                    end_head: [0xff; 20],
                    repo_salt: salt(0xa1),
                    rules_hash: [0xc1; 32],
                },
                RepoInput {
                    original_url: "git@github.com:baz/quux.git".into(),
                    branch: "main".into(),
                    start_head: [0x11; 20],
                    end_head: [0x22; 20],
                    repo_salt: salt(0xa2),
                    rules_hash: [0xc2; 32],
                },
            ],
        ).unwrap();
        let root = verify_manifest(&m).unwrap();
        assert_eq!(format!("0x{}", hex::encode(root)), m.repo_set_root_hex);
        let proof = build_inclusion_proof(&m, 1).unwrap();
        let leaf = record_leaf(&m.repos[1]).unwrap();
        assert!(crate::merkle::verify_proof(leaf, &proof, root));
    }

    #[test]
    fn manifest_hash_is_deterministic() {
        let m1 = build_manifest([1u8; 32], 1, "t".into(), vec![]).unwrap();
        let m2 = build_manifest([1u8; 32], 1, "t".into(), vec![]).unwrap();
        assert_eq!(manifest_hash(&m1), manifest_hash(&m2));
    }
}
