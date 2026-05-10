//! Alloy bindings for the on-chain `ClaimVault`.
//!
//! Generated via the `sol!` macro from a hand-written ABI snippet so we
//! don't take a dependency on the compiled contract artifact.

use alloy_sol_types::sol;

sol! {
    #[sol(rpc)]
    contract ClaimVault {
        function moderator() external view returns (address);
        function claimsPaused() external view returns (bool);
        function currentVerifier() external view returns (address);
        function programVKey() external view returns (bytes32);
        function vaultBalance() external view returns (uint256);
        function isNullifierUsed(bytes32 nullifier) external view returns (bool);
        function periods(uint256 periodId) external view returns (
            uint256 start,
            uint256 end,
            uint256 fixedPayoutAmount,
            uint64  maxClaims,
            uint64  claimedCount,
            bool    active,
            bool    exists
        );
        function repoRoots(bytes32 rootId) external view returns (
            bytes32 repoSetRoot,
            uint256 periodId,
            string  manifestUrl,
            bytes32 manifestHash,
            bool    enabled,
            bool    exists
        );

        function donate() external payable;

        function claim(
            bytes32 rootId,
            uint256 periodId,
            address recipient,
            uint64  claimIndex,
            bytes32 nullifier,
            bytes   calldata proofBytes,
            bytes   calldata publicValues
        ) external;
    }
}
