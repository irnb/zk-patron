//! Read / write manifest JSON files from disk and verify their integrity.

use std::path::Path;

use anyhow::{Context, Result};
use zkgit_lib::manifest::{manifest_hash, verify_manifest, Manifest};

pub fn load_manifest(path: &Path) -> Result<Manifest> {
    let s = std::fs::read_to_string(path)
        .with_context(|| format!("reading manifest at {}", path.display()))?;
    let m: Manifest = serde_json::from_str(&s)
        .with_context(|| format!("parsing manifest at {}", path.display()))?;
    Ok(m)
}

pub fn save_manifest(path: &Path, manifest: &Manifest) -> Result<()> {
    let json = serde_json::to_vec_pretty(manifest)?;
    std::fs::write(path, json)
        .with_context(|| format!("writing manifest at {}", path.display()))
}

/// Verify a manifest's `repoSetRoot` and (optionally) compare the
/// `manifestHash` against an expected value.
pub fn verify_with_hash(manifest: &Manifest, expected_hash: Option<[u8; 32]>) -> Result<[u8; 32]> {
    let root = verify_manifest(manifest).context("verifying repoSetRoot")?;
    let h = manifest_hash(manifest);
    if let Some(expected) = expected_hash {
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
