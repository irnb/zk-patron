//! Solidity-ABI-compatible public values committed by the SP1 guest.
//!
//! The struct is declared with `alloy_sol_types::sol!` so the same definition
//! is reachable from Rust (via `PublicValuesStruct`) and from Solidity (via
//! `abi.decode(publicValues, (bytes32, bytes32, uint256, address, uint64,
//! uint256, bytes32, uint256, address))`).

use alloy_primitives::{Address, FixedBytes, U256};
use alloy_sol_types::{sol, SolValue};

sol! {
    /// Public values committed by the SP1 guest and decoded on-chain.
    #[derive(Debug, PartialEq, Eq)]
    struct PublicValuesStruct {
        bytes32 rootId;
        bytes32 repoSetRoot;
        uint256 periodId;
        address recipient;
        uint64  claimIndex;
        uint256 fixedPayoutAmount;
        bytes32 nullifier;
        uint256 chainId;
        address contractAddress;
    }
}

impl PublicValuesStruct {
    pub fn abi_encode_packed_struct(&self) -> Vec<u8> {
        SolValue::abi_encode(self)
    }
}

/// Convenience builder used by the host and the guest tests.
#[allow(clippy::too_many_arguments)]
pub fn build(
    root_id: [u8; 32],
    repo_set_root: [u8; 32],
    period_id: u64,
    recipient: [u8; 20],
    claim_index: u64,
    fixed_payout_amount_wei: u128,
    nullifier: [u8; 32],
    chain_id: u64,
    contract_address: [u8; 20],
) -> PublicValuesStruct {
    PublicValuesStruct {
        rootId: FixedBytes::from(root_id),
        repoSetRoot: FixedBytes::from(repo_set_root),
        periodId: U256::from(period_id),
        recipient: Address::from(recipient),
        claimIndex: claim_index,
        fixedPayoutAmount: U256::from(fixed_payout_amount_wei),
        nullifier: FixedBytes::from(nullifier),
        chainId: U256::from(chain_id),
        contractAddress: Address::from(contract_address),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encode_decode() {
        let pv = build(
            [1u8; 32],
            [2u8; 32],
            7,
            [9u8; 20],
            3,
            10u128.pow(18),
            [4u8; 32],
            31337,
            [0xab; 20],
        );
        let bytes = SolValue::abi_encode(&pv);
        let decoded = PublicValuesStruct::abi_decode(&bytes, true).unwrap();
        assert_eq!(pv, decoded);
    }
}
