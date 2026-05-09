// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ISP1Verifier} from "../interfaces/ISP1Verifier.sol";

/// @notice Mock SP1 verifier used in unit tests.
///
/// `verifyProof` succeeds iff the registered (vkey, publicValues, proofBytes)
/// triple matches one previously registered via `setValid`. This lets tests
/// exercise the contract's revert/payout paths without running the real
/// Groth16 verifier.
contract MockSP1Verifier is ISP1Verifier {
    error MockProofRejected();

    mapping(bytes32 => bool) public isValid;

    function _key(bytes32 vkey, bytes calldata pv, bytes calldata proof) internal pure returns (bytes32) {
        return keccak256(abi.encode(vkey, pv, proof));
    }

    /// @notice Register a (vkey, publicValues, proofBytes) triple as valid.
    function setValid(bytes32 vkey, bytes calldata pv, bytes calldata proof, bool ok) external {
        isValid[_key(vkey, pv, proof)] = ok;
    }

    function verifyProof(bytes32 vkey, bytes calldata pv, bytes calldata proof) external view override {
        if (!isValid[_key(vkey, pv, proof)]) revert MockProofRejected();
    }
}
