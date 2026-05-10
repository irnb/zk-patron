//! Nullifier derivation.
//!
//! `nullifier = keccak( HASH_DOMAIN_NULLIFIER
//!                    || hidden_key_id (32 bytes)
//!                    || hidden_canonical_repo_id_hash (32 bytes)
//!                    || period_id (32 bytes BE)
//!                    || claim_index (8 bytes BE)
//!                    || contract_address (20 bytes)
//!                    || chain_id (32 bytes BE) )`
//!
//! `hidden_key_id = keccak(HASH_DOMAIN_KEY_ID || raw_ed25519_signature)` where
//! `raw_ed25519_signature` is the deterministic Ed25519 signature the
//! contributor produces with `ssh-keygen -Y sign -n zk-git-key-fp-v1`
//! over [`crate::constants::KEY_FP_MESSAGE`].
//!
//! Why a signature and not the public key? Because Ed25519 is RFC 8032
//! deterministic, the signature is unique per key but unguessable to an
//! observer (it requires the secret key to compute). This defeats the
//! dictionary attack where an attacker enumerates known repo / pubkey
//! pairs and brute-forces the nullifier preimage.
//!
//! The repo id hash is `keccak(HASH_DOMAIN_REPO_ID || canonical_url)`.

use crate::{
    constants::{HASH_DOMAIN_KEY_ID, HASH_DOMAIN_NULLIFIER},
    hashing::keccak_many,
};

/// Derive the 32-byte `key_id` from the raw 64-byte Ed25519 signature
/// returned by `ssh-keygen -Y sign -n zk-git-key-fp-v1` over `KEY_FP_MESSAGE`.
pub fn key_id_from_fp_sig(raw_ed25519_sig: &[u8; 64]) -> [u8; 32] {
    keccak_many(&[HASH_DOMAIN_KEY_ID, raw_ed25519_sig])
}

pub fn nullifier(
    hidden_key_id: &[u8; 32],
    hidden_repo_id_hash: &[u8; 32],
    period_id: u64,
    claim_index: u64,
    contract_address: &[u8; 20],
    chain_id: u64,
) -> [u8; 32] {
    let mut period_be = [0u8; 32];
    period_be[24..].copy_from_slice(&period_id.to_be_bytes());

    let claim_be = claim_index.to_be_bytes();

    let mut chain_be = [0u8; 32];
    chain_be[24..].copy_from_slice(&chain_id.to_be_bytes());

    keccak_many(&[
        HASH_DOMAIN_NULLIFIER,
        hidden_key_id,
        hidden_repo_id_hash,
        &period_be,
        &claim_be,
        contract_address,
        &chain_be,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_inputs_yield_distinct_nullifiers() {
        let kid = [1u8; 32];
        let rid = [2u8; 32];
        let addr = [3u8; 20];
        let n0 = nullifier(&kid, &rid, 1, 0, &addr, 31337);
        let n1 = nullifier(&kid, &rid, 1, 1, &addr, 31337);
        let n_other_kid = nullifier(&[9u8; 32], &rid, 1, 0, &addr, 31337);
        let n_other_period = nullifier(&kid, &rid, 2, 0, &addr, 31337);
        assert_ne!(n0, n1);
        assert_ne!(n0, n_other_kid);
        assert_ne!(n0, n_other_period);
    }

    #[test]
    fn key_id_uses_full_signature_bytes() {
        let s1 = [0u8; 64];
        let mut s2 = [0u8; 64];
        s2[63] = 1;
        assert_ne!(key_id_from_fp_sig(&s1), key_id_from_fp_sig(&s2));
    }
}
