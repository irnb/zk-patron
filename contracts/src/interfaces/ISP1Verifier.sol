// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// @notice Minimal interface for an SP1 Groth16 verifier contract.
///
/// This matches the surface of `sp1-contracts/SP1VerifierGroth16` so the
/// vault can talk to either the real verifier or our mock.
interface ISP1Verifier {
    /// @dev Reverts with a verifier-specific error if the proof does not
    /// verify under `programVKey` for `publicValues`.
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes)
        external
        view;
}
