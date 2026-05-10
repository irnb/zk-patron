// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Script, console2} from "forge-std/Script.sol";
import {ClaimVault} from "../src/ClaimVault.sol";
import {MockSP1Verifier} from "../src/mocks/MockSP1Verifier.sol";

/// @notice Local deploy script for the e2e harness.
///
/// Reads:
///   MODERATOR     — address of the moderator multisig (or EOA in tests)
///   PROGRAM_VKEY  — SP1 program verification key (bytes32)
///   USE_MOCK      — "1" to deploy a MockSP1Verifier alongside the vault
///   VERIFIER      — pre-deployed verifier address (only when USE_MOCK != "1")
contract Deploy is Script {
    function run() external returns (address vault, address verifier) {
        address moderator = vm.envAddress("MODERATOR");
        bytes32 vkey = vm.envBytes32("PROGRAM_VKEY");
        bool useMock = (vm.envOr("USE_MOCK", string("0"))).equal("1") || vm.envOr("USE_MOCK", string("0")).equal("true");

        vm.startBroadcast();
        if (useMock) {
            verifier = address(new MockSP1Verifier());
        } else {
            verifier = vm.envAddress("VERIFIER");
        }
        vault = address(new ClaimVault(moderator, verifier, vkey));
        vm.stopBroadcast();

        console2.log("Verifier:", verifier);
        console2.log("Vault:   ", vault);
    }
}

/// @dev Tiny helper to compare strings (Solidity has no built-in `==`).
library StringEq {
    function equal(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}

using StringEq for string;
