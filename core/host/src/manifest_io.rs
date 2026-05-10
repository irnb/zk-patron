//! Read / write manifest JSON files from disk and verify their integrity.
//!
//! `save_manifest` writes the **canonical compact JSON** so the bytes on
//! disk are exactly what `manifest_hash` (and the on-chain `manifestHash`
//! field) commit to. Pretty-printing is intentionally not used for the
//! authoritative file.

use std::path::Path;

use anyhow::{Context, Result};
use zkgit_lib::{
    hashing::keccak,
    manifest::{verify_manifest, Manifest},
};

/// Load a manifest from disk and return both the parsed struct **and** the
/// raw bytes that were on disk. The raw bytes are what should be hashed
/// when verifying against an on-chain `manifestHash` field.
pub fn load_manifest_with_bytes(path: &Path) -> Result<(Manifest, Vec<u8>)> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading manifest at {}", path.display()))?;
    let m: Manifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing manifest at {}", path.display()))?;
    Ok((m, bytes))
}

pub fn load_manifest(path: &Path) -> Result<Manifest> {
    Ok(load_manifest_with_bytes(path)?.0)
}

/// Write a manifest as **canonical compact JSON** so
/// `keccak256(file_contents) == manifest_hash(manifest)`.
pub fn save_manifest(path: &Path, manifest: &Manifest) -> Result<()> {
    let json = serde_json::to_vec(manifest)?;
    std::fs::write(path, json)
        .with_context(|| format!("writing manifest at {}", path.display()))
}

/// Verify a manifest's `repoSetRoot` and (optionally) compare the
/// `manifestHash` against `keccak256(bytes)`.
///
/// `bytes` is the raw byte content of the manifest file (what was fetched
/// from `manifestUrl`). Hashing the raw bytes — not the re-serialized
/// struct — is what matches the on-chain semantics.
pub fn verify_with_hash(
    manifest: &Manifest,
    bytes: &[u8],
    expected_hash: Option<[u8; 32]>,
) -> Result<[u8; 32]> {
    let root = verify_manifest(manifest).context("verifying repoSetRoot")?;
    if let Some(expected) = expected_hash {
        let h = keccak(bytes);
        if h != expected {
            anyhow::bail!(
                "manifestHash mismatch: computed {} expected {}",
                hex::encode(h),
                hex::encode(expected),
            );
        }
    }
    Ok(root)
}
