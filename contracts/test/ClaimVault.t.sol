// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Test, console2} from "forge-std/Test.sol";
import {ClaimVault} from "../src/ClaimVault.sol";
import {MockSP1Verifier} from "../src/mocks/MockSP1Verifier.sol";

contract ClaimVaultTest is Test {
    ClaimVault internal vault;
    MockSP1Verifier internal verifier;

    address internal moderator = address(0xA11CE);
    address internal donor = address(0xD00B);
    address internal recipient = address(0xBEEF);
    address internal stranger = address(0xCAFE);

    bytes32 internal constant VKEY = bytes32(uint256(0xABCDEF));
    bytes32 internal constant ROOT_ID = bytes32(uint256(0x10001));
    bytes32 internal constant REPO_SET_ROOT = bytes32(uint256(0x20002));
    uint256 internal constant PERIOD_ID = 7;
    uint256 internal constant PAYOUT = 0.5 ether;
    uint64 internal constant MAX_CLAIMS = 2;

    bytes internal constant DUMMY_PROOF = hex"deadbeef";

    function setUp() public {
        verifier = new MockSP1Verifier();
        vm.prank(moderator);
        vault = new ClaimVault(moderator, address(verifier), VKEY);

        vm.deal(donor, 10 ether);
        vm.deal(stranger, 1 ether);
    }

    // --- helpers --------------------------------------------------------

    function _setupHappyPath(uint64 claimIndex, address rcpt, bytes32 nullifier)
        internal
        returns (bytes memory publicValues)
    {
        // Period
        vm.startPrank(moderator);
        vault.createOrUpdatePeriod(
            PERIOD_ID, block.timestamp - 1, block.timestamp + 1 days, PAYOUT, MAX_CLAIMS, true
        );
        vault.addRepoRoot(ROOT_ID, PERIOD_ID, REPO_SET_ROOT, "https://example.com/manifest.json", bytes32(uint256(0xAAAA)));
        vm.stopPrank();

        publicValues = abi.encode(
            ROOT_ID,
            REPO_SET_ROOT,
            PERIOD_ID,
            rcpt,
            claimIndex,
            PAYOUT,
            nullifier,
            block.chainid,
            address(vault)
        );

        verifier.setValid(VKEY, publicValues, DUMMY_PROOF, true);

        // Fund vault
        vm.prank(donor);
        (bool ok,) = address(vault).call{value: 5 ether}("");
        require(ok, "donate failed");
    }

    // --- access control -------------------------------------------------

    function test_OnlyModeratorCanConfigure() public {
        vm.startPrank(stranger);
        vm.expectRevert(ClaimVault.NotModerator.selector);
        vault.setVerifier(address(verifier), VKEY);
        vm.expectRevert(ClaimVault.NotModerator.selector);
        vault.createOrUpdatePeriod(1, 0, 1, 1, 1, true);
        vm.expectRevert(ClaimVault.NotModerator.selector);
        vault.addRepoRoot(bytes32(uint256(1)), 1, bytes32(0), "", bytes32(0));
        vm.expectRevert(ClaimVault.NotModerator.selector);
        vault.setRepoRootEnabled(bytes32(uint256(1)), false);
        vm.expectRevert(ClaimVault.NotModerator.selector);
        vault.setClaimsPaused(true);
        vm.stopPrank();
    }

    // --- donations ------------------------------------------------------

    function test_DonationsIncreaseBalance() public {
        assertEq(vault.vaultBalance(), 0);
        vm.prank(donor);
        (bool ok,) = address(vault).call{value: 1.23 ether}("");
        assertTrue(ok);
        assertEq(vault.vaultBalance(), 1.23 ether);
        vm.prank(donor);
        vault.donate{value: 0.77 ether}();
        assertEq(vault.vaultBalance(), 2 ether);
    }

    function test_NoModeratorWithdrawal() public {
        // Donate.
        vm.prank(donor);
        (bool ok,) = address(vault).call{value: 1 ether}("");
        require(ok, "donate failed");

        // There is intentionally no `withdraw` function. Confirm the moderator
        // cannot pull funds via any of the configuration entry points.
        uint256 beforeBal = address(moderator).balance;
        vm.startPrank(moderator);
        vault.setClaimsPaused(true);
        vault.setClaimsPaused(false);
        vault.createOrUpdatePeriod(99, block.timestamp, block.timestamp + 1, 1 ether, 1, true);
        vm.stopPrank();
        assertEq(address(moderator).balance, beforeBal);
        assertEq(vault.vaultBalance(), 1 ether);
    }

    // --- happy claim ----------------------------------------------------

    function test_ClaimPaysAndMarksNullifier() public {
        bytes32 nullifier = bytes32(uint256(0xA1));
        bytes memory pv = _setupHappyPath(0, recipient, nullifier);
        uint256 before = recipient.balance;
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 0, nullifier, DUMMY_PROOF, pv);
        assertEq(recipient.balance, before + PAYOUT);
        assertTrue(vault.isNullifierUsed(nullifier));
    }

    function test_ClaimEmitsEvent() public {
        bytes32 nullifier = bytes32(uint256(0xC1A));
        bytes memory pv = _setupHappyPath(1, recipient, nullifier);
        vm.expectEmit(true, true, true, true, address(vault));
        emit ClaimVault.Claimed(ROOT_ID, PERIOD_ID, recipient, 1, nullifier, PAYOUT);
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 1, nullifier, DUMMY_PROOF, pv);
    }

    // --- revert paths ---------------------------------------------------

    function test_Revert_NullifierReused() public {
        bytes32 nullifier = bytes32(uint256(0xDEAD));
        bytes memory pv = _setupHappyPath(0, recipient, nullifier);
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 0, nullifier, DUMMY_PROOF, pv);
        vm.expectRevert(ClaimVault.NullifierUsed.selector);
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 0, nullifier, DUMMY_PROOF, pv);
    }

    function test_Revert_PeriodClaimCapReached() public {
        // MAX_CLAIMS = 2; consume both, then a third should revert.
        bytes32 n1 = bytes32(uint256(0x9001));
        bytes32 n2 = bytes32(uint256(0x9002));
        bytes32 n3 = bytes32(uint256(0x9003));
        bytes memory pv1 = _setupHappyPath(0, recipient, n1);
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 0, n1, DUMMY_PROOF, pv1);

        bytes memory pv2 = abi.encode(
            ROOT_ID, REPO_SET_ROOT, PERIOD_ID, recipient, uint64(1), PAYOUT, n2,
            block.chainid, address(vault)
        );
        verifier.setValid(VKEY, pv2, DUMMY_PROOF, true);
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 1, n2, DUMMY_PROOF, pv2);

        bytes memory pv3 = abi.encode(
            ROOT_ID, REPO_SET_ROOT, PERIOD_ID, recipient, uint64(2), PAYOUT, n3,
            block.chainid, address(vault)
        );
        verifier.setValid(VKEY, pv3, DUMMY_PROOF, true);
        vm.expectRevert(ClaimVault.PeriodClaimCapReached.selector);
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 2, n3, DUMMY_PROOF, pv3);
    }

    function test_PeriodClaimedCount_IncrementsPerSuccessfulClaim() public {
        bytes32 n1 = bytes32(uint256(0xAA01));
        bytes memory pv1 = _setupHappyPath(0, recipient, n1);

        (,,,, uint64 claimedBefore,, ) = vault.periods(PERIOD_ID);
        assertEq(claimedBefore, 0);

        vault.claim(ROOT_ID, PERIOD_ID, recipient, 0, n1, DUMMY_PROOF, pv1);

        (,,,, uint64 claimedAfter,, ) = vault.periods(PERIOD_ID);
        assertEq(claimedAfter, 1);
    }

    function test_Revert_DisabledRoot() public {
        bytes32 nullifier = bytes32(uint256(0x1));
        bytes memory pv = _setupHappyPath(0, recipient, nullifier);
        vm.prank(moderator);
        vault.setRepoRootEnabled(ROOT_ID, false);
        vm.expectRevert(ClaimVault.RootDisabled.selector);
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 0, nullifier, DUMMY_PROOF, pv);
    }

    function test_Revert_InactivePeriod() public {
        bytes32 nullifier = bytes32(uint256(0x2));
        bytes memory pv = _setupHappyPath(0, recipient, nullifier);
        vm.prank(moderator);
        vault.createOrUpdatePeriod(
            PERIOD_ID, block.timestamp - 1, block.timestamp + 1 days, PAYOUT, MAX_CLAIMS, false
        );
        vm.expectRevert(ClaimVault.PeriodInactive.selector);
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 0, nullifier, DUMMY_PROOF, pv);
    }

    function test_Revert_OutOfWindow() public {
        bytes32 nullifier = bytes32(uint256(0x3));
        bytes memory pv = _setupHappyPath(0, recipient, nullifier);
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(ClaimVault.PeriodOutOfWindow.selector);
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 0, nullifier, DUMMY_PROOF, pv);
    }

    function test_Revert_Paused() public {
        bytes32 nullifier = bytes32(uint256(0x4));
        bytes memory pv = _setupHappyPath(0, recipient, nullifier);
        vm.prank(moderator);
        vault.setClaimsPaused(true);
        vm.expectRevert(ClaimVault.ClaimsArePaused.selector);
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 0, nullifier, DUMMY_PROOF, pv);
    }

    function test_Revert_WrongRecipientInPV() public {
        bytes32 nullifier = bytes32(uint256(0x5));
        // PV claims `stranger` is the recipient but tx says `recipient`.
        bytes memory badPv = _setupHappyPath(0, stranger, nullifier);
        vm.expectRevert(abi.encodeWithSelector(ClaimVault.PublicValuesMismatch.selector, "recipient"));
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 0, nullifier, DUMMY_PROOF, badPv);
    }

    function test_Revert_UnknownRoot() public {
        bytes32 nullifier = bytes32(uint256(0x6));
        bytes memory pv = _setupHappyPath(0, recipient, nullifier);
        bytes32 fakeRoot = bytes32(uint256(0xF00D));
        vm.expectRevert(ClaimVault.UnknownRoot.selector);
        vault.claim(fakeRoot, PERIOD_ID, recipient, 0, nullifier, DUMMY_PROOF, pv);
    }

    function test_Revert_BadProof() public {
        bytes32 nullifier = bytes32(uint256(0x7));
        bytes memory pv = _setupHappyPath(0, recipient, nullifier);
        bytes memory badProof = hex"f00dbabe";
        // We didn't register `badProof` with the mock verifier.
        vm.expectRevert(MockSP1Verifier.MockProofRejected.selector);
        vault.claim(ROOT_ID, PERIOD_ID, recipient, 0, nullifier, badProof, pv);
    }

    // --- new safety invariants ---------------------------------------

    function test_Revert_EmptyVKey_OnConstruct() public {
        vm.expectRevert(ClaimVault.EmptyVKey.selector);
        new ClaimVault(moderator, address(verifier), bytes32(0));
    }

    function test_Revert_EmptyVKey_OnSetVerifier() public {
        vm.prank(moderator);
        vm.expectRevert(ClaimVault.EmptyVKey.selector);
        vault.setVerifier(address(verifier), bytes32(0));
    }

    function test_Revert_AddRepoRoot_UnknownPeriod() public {
        vm.prank(moderator);
        vm.expectRevert(ClaimVault.UnknownPeriod.selector);
        vault.addRepoRoot(bytes32(uint256(1)), 999, bytes32(0), "u", bytes32(0));
    }

    function test_Revert_Underfunded() public {
        bytes32 nullifier = bytes32(uint256(0x8));
        bytes memory pv = _setupHappyPath(0, recipient, nullifier);
        // Drain the vault balance via state cheat; just simulate by recreating
        // a smaller vault. Easier: deploy a fresh vault with only a tiny donation.
        ClaimVault tinyVault;
        vm.prank(moderator);
        tinyVault = new ClaimVault(moderator, address(verifier), VKEY);
        vm.startPrank(moderator);
        tinyVault.createOrUpdatePeriod(
            PERIOD_ID, block.timestamp - 1, block.timestamp + 1 days, PAYOUT, MAX_CLAIMS, true
        );
        tinyVault.addRepoRoot(ROOT_ID, PERIOD_ID, REPO_SET_ROOT, "u", bytes32(uint256(0)));
        vm.stopPrank();
        // Fund less than payout.
        vm.deal(donor, 0.1 ether);
        vm.prank(donor);
        (bool ok,) = address(tinyVault).call{value: 0.1 ether}("");
        require(ok, "donate failed");
        // Re-encode publicValues with the new vault address.
        bytes memory pv2 = abi.encode(
            ROOT_ID, REPO_SET_ROOT, PERIOD_ID, recipient, uint64(0), PAYOUT, nullifier, block.chainid, address(tinyVault)
        );
        verifier.setValid(VKEY, pv2, DUMMY_PROOF, true);
        vm.expectRevert(ClaimVault.InsufficientVaultBalance.selector);
        tinyVault.claim(ROOT_ID, PERIOD_ID, recipient, 0, nullifier, DUMMY_PROOF, pv2);
        // silence unused
        pv;
    }
}
