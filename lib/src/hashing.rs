//! Keccak256 helpers used everywhere on-chain and inside the guest.

use tiny_keccak::{Hasher, Keccak};

/// Keccak256 of a single byte slice.
pub fn keccak(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak::v256();
    h.update(data);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// Keccak256 of the concatenation of multiple byte slices.
pub fn keccak_many(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak::v256();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// Domain-separated hash: `keccak(domain || msg)`.
///
/// Domain tags are constants in [`crate::constants`].
pub fn domain_hash(domain: &[u8], msg: &[u8]) -> [u8; 32] {
    keccak_many(&[domain, msg])
}
