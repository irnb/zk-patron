//! Construction of the fresh claim message that the contributor signs with
//! their hidden SSH Ed25519 key.
//!
//! The signed payload binds the public claim parameters together so a
//! signature gathered for one (chain, contract, root, period, recipient,
//! claimIndex, amount) tuple cannot be replayed against another.

use crate::{constants::HASH_DOMAIN_CLAIM, hashing::keccak_many};

/// Bytes the contributor signs with `ssh-keygen -Y sign -n zk-git-claim-v1`.
///
/// Layout (all big-endian, fixed widths so encoding is unambiguous):
///
/// ```text
/// HASH_DOMAIN_CLAIM (15 bytes)
/// chainId           (32 bytes)
/// contractAddress   (20 bytes)
/// rootId            (32 bytes)
/// periodId          (32 bytes)
/// recipient         (20 bytes)
/// claimIndex        ( 8 bytes)
/// fixedPayoutAmount (32 bytes)
/// ```
pub fn build_claim_message(
    chain_id: u64,
    contract_address: [u8; 20],
    root_id: [u8; 32],
    period_id: u64,
    recipient: [u8; 20],
    claim_index: u64,
    fixed_payout_amount_be: [u8; 32],
) -> Vec<u8> {
    let mut chain_id_be = [0u8; 32];
    chain_id_be[24..].copy_from_slice(&chain_id.to_be_bytes());

    let mut period_id_be = [0u8; 32];
    period_id_be[24..].copy_from_slice(&period_id.to_be_bytes());

    let claim_index_be = claim_index.to_be_bytes();

    let mut out = Vec::with_capacity(15 + 32 + 20 + 32 + 32 + 20 + 8 + 32);
    out.extend_from_slice(HASH_DOMAIN_CLAIM);
    out.extend_from_slice(&chain_id_be);
    out.extend_from_slice(&contract_address);
    out.extend_from_slice(&root_id);
    out.extend_from_slice(&period_id_be);
    out.extend_from_slice(&recipient);
    out.extend_from_slice(&claim_index_be);
    out.extend_from_slice(&fixed_payout_amount_be);
    out
}

/// Convenience: keccak digest of the claim message. Useful for logs and tests
/// but the actual SSH signature is over the full message bytes.
pub fn claim_message_digest(msg: &[u8]) -> [u8; 32] {
    keccak_many(&[msg])
}
