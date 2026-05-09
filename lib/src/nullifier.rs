//! Nullifier derivation.
//!
//! `nullifier = keccak( HASH_DOMAIN_NULLIFIER
//!                    || hidden_signing_pubkey (32 bytes)
//!                    || hidden_canonical_repo_id_hash (32 bytes)
//!                    || period_id (32 bytes BE)
//!                    || claim_index (8 bytes BE)
//!                    || contract_address (20 bytes)
//!                    || chain_id (32 bytes BE) )`
//!
//! The hidden signing pubkey is the raw Ed25519 32-byte public key. The repo
//! id hash is `keccak(HASH_DOMAIN_REPO_ID || canonical_url)`. Both stay
//! private — only the resulting nullifier is revealed.

use crate::{constants::HASH_DOMAIN_NULLIFIER, hashing::keccak_many};

pub fn nullifier(
    hidden_signing_pubkey: &[u8; 32],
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
        hidden_signing_pubkey,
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
        let pk = [1u8; 32];
        let rid = [2u8; 32];
        let addr = [3u8; 20];
        let n0 = nullifier(&pk, &rid, 1, 0, &addr, 31337);
        let n1 = nullifier(&pk, &rid, 1, 1, &addr, 31337);
        let n_other_pk = nullifier(&[9u8; 32], &rid, 1, 0, &addr, 31337);
        let n_other_period = nullifier(&pk, &rid, 2, 0, &addr, 31337);
        assert_ne!(n0, n1);
        assert_ne!(n0, n_other_pk);
        assert_ne!(n0, n_other_period);
    }
}
