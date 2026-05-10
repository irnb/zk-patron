// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ISP1Verifier} from "./interfaces/ISP1Verifier.sol";

/// @title ClaimVault — SP1 Git-Contribution Private Claim Vault (v1)
/// @notice Donors fund a native-asset pool. A moderator publishes enabled
/// repo-set roots. Contributors prove (in zk) that they hold an SSH Ed25519
/// key that signed at least one qualifying commit in a supported repo, and
/// claim a fixed payout per (root, period, claimIndex).
///
/// What is public: recipient, periodId, rootId, claimIndex, amount, nullifier,
/// timing. What is private: which repo, which commit, which signing key, and
/// the DAG path.
contract ClaimVault {
    // ---------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------
    error NotModerator();
    error ClaimsArePaused();
    error PeriodInactive();
    error PeriodOutOfWindow();
    error UnknownRoot();
    error RootDisabled();
    error RootPeriodMismatch();
    error NullifierUsed();
    error InsufficientVaultBalance();
    error PublicValuesMismatch(string field);
    error PublicValuesWrongLength();
    error VerifierNotSet();
    error PayoutFailed();
    error EmptyVKey();
    error UnknownPeriod();
    error PeriodClaimCapReached();

    // ---------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------
    event Donated(address indexed from, uint256 amount);
    event ModeratorTransferred(address indexed from, address indexed to);
    event VerifierUpdated(address indexed verifier, bytes32 programVKey);
    event PeriodUpserted(
        uint256 indexed periodId,
        uint256 start,
        uint256 end,
        uint256 fixedPayoutAmount,
        uint64 maxClaims,
        bool active
    );
    event RepoRootAdded(
        bytes32 indexed rootId,
        uint256 indexed periodId,
        bytes32 repoSetRoot,
        string manifestUrl,
        bytes32 manifestHash
    );
    event RepoRootEnabledSet(bytes32 indexed rootId, bool enabled);
    event ClaimsPausedSet(bool paused);
    event Claimed(
        bytes32 indexed rootId,
        uint256 indexed periodId,
        address indexed recipient,
        uint64 claimIndex,
        bytes32 nullifier,
        uint256 amount
    );

    // ---------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------
    address public moderator;
    bool public claimsPaused;

    /// SP1 Groth16 verifier address (the "currentVerifier"). Updating this
    /// implicitly invalidates artifacts generated for an obsolete program.
    address public currentVerifier;
    /// SP1 program verification key for the zkgit guest program.
    bytes32 public programVKey;

    /// `maxClaims` is the **total** number of payouts the vault will fund
    /// during this period (across all contributors and roots). Each
    /// successful `claim()` increments `claimedCount`; the period is
    /// exhausted once `claimedCount == maxClaims`.
    ///
    /// The nullifier no longer mixes `claimIndex`, so a single
    /// contributor can claim **at most once** per `(rootId, period)` —
    /// a second submission from the same SSH key in the same period
    /// produces the same nullifier and reverts on `NullifierUsed`.
    /// `claimIndex` remains as a sub-index for slot accounting / future
    /// use (it is bound into the SSH claim signature and cross-checked
    /// against the public values), but it does **not** enable multiple
    /// claims per key.
    struct Period {
        uint256 start;
        uint256 end;
        uint256 fixedPayoutAmount;
        uint64 maxClaims;
        uint64 claimedCount;
        bool active;
        bool exists;
    }

    mapping(uint256 => Period) public periods;

    struct RepoRoot {
        bytes32 repoSetRoot;
        uint256 periodId;
        string manifestUrl;
        bytes32 manifestHash;
        bool enabled;
        bool exists;
    }

    mapping(bytes32 => RepoRoot) public repoRoots;
    mapping(bytes32 => bool) public usedNullifiers;

    // ---------------------------------------------------------------------
    // Modifiers
    // ---------------------------------------------------------------------
    modifier onlyModerator() {
        if (msg.sender != moderator) revert NotModerator();
        _;
    }

    // ---------------------------------------------------------------------
    // Construction
    // ---------------------------------------------------------------------
    constructor(address moderator_, address verifier_, bytes32 programVKey_) {
        if (programVKey_ == bytes32(0)) revert EmptyVKey();
        moderator = moderator_;
        currentVerifier = verifier_;
        programVKey = programVKey_;
        emit ModeratorTransferred(address(0), moderator_);
        emit VerifierUpdated(verifier_, programVKey_);
    }

    // ---------------------------------------------------------------------
    // Funding
    // ---------------------------------------------------------------------
    receive() external payable {
        emit Donated(msg.sender, msg.value);
    }

    function donate() external payable {
        emit Donated(msg.sender, msg.value);
    }

    // ---------------------------------------------------------------------
    // Moderator: configuration
    // ---------------------------------------------------------------------
    function setVerifier(address verifier_, bytes32 programVKey_) external onlyModerator {
        if (programVKey_ == bytes32(0)) revert EmptyVKey();
        currentVerifier = verifier_;
        programVKey = programVKey_;
        emit VerifierUpdated(verifier_, programVKey_);
    }

    function createOrUpdatePeriod(
        uint256 periodId,
        uint256 start,
        uint256 end,
        uint256 fixedPayoutAmount,
        uint64 maxClaims,
        bool active
    ) external onlyModerator {
        // Preserve `claimedCount` across updates so a moderator editing
        // metadata mid-period (e.g. extending `end`) doesn't reset the cap.
        uint64 priorClaimedCount = periods[periodId].claimedCount;
        periods[periodId] = Period({
            start: start,
            end: end,
            fixedPayoutAmount: fixedPayoutAmount,
            maxClaims: maxClaims,
            claimedCount: priorClaimedCount,
            active: active,
            exists: true
        });
        emit PeriodUpserted(periodId, start, end, fixedPayoutAmount, maxClaims, active);
    }

    function addRepoRoot(
        bytes32 rootId,
        uint256 periodId,
        bytes32 repoSetRoot,
        string calldata manifestUrl,
        bytes32 manifestHash
    ) external onlyModerator {
        if (!periods[periodId].exists) revert UnknownPeriod();
        repoRoots[rootId] = RepoRoot({
            repoSetRoot: repoSetRoot,
            periodId: periodId,
            manifestUrl: manifestUrl,
            manifestHash: manifestHash,
            enabled: true,
            exists: true
        });
        emit RepoRootAdded(rootId, periodId, repoSetRoot, manifestUrl, manifestHash);
    }

    function setRepoRootEnabled(bytes32 rootId, bool enabled) external onlyModerator {
        if (!repoRoots[rootId].exists) revert UnknownRoot();
        repoRoots[rootId].enabled = enabled;
        emit RepoRootEnabledSet(rootId, enabled);
    }

    function setClaimsPaused(bool paused) external onlyModerator {
        claimsPaused = paused;
        emit ClaimsPausedSet(paused);
    }

    function transferModerator(address newModerator) external onlyModerator {
        emit ModeratorTransferred(moderator, newModerator);
        moderator = newModerator;
    }

    // ---------------------------------------------------------------------
    // Claim
    // ---------------------------------------------------------------------
    /// @notice Submit an SP1-proved claim and (on success) receive the
    /// period's fixed payout.
    /// @param rootId        The repo-set root identifier (per-manifest).
    /// @param periodId      The active period the claim is for.
    /// @param recipient     The native-asset recipient.
    /// @param claimIndex    Per-(rootId,periodId) sub-index. Bound into the
    ///                      SSH claim signature and cross-checked against
    ///                      the public values; serves as a slot tag only
    ///                      and does not gate uniqueness (the nullifier
    ///                      already binds the (key, period) pair).
    /// @param nullifier     Disclosed nullifier; reverts if already used.
    /// @param proofBytes    SP1 Groth16 proof bytes.
    /// @param publicValues  ABI-encoded `PublicValuesStruct` from the guest.
    function claim(
        bytes32 rootId,
        uint256 periodId,
        address recipient,
        uint64 claimIndex,
        bytes32 nullifier,
        bytes calldata proofBytes,
        bytes calldata publicValues
    ) external {
        if (claimsPaused) revert ClaimsArePaused();

        Period memory p = periods[periodId];
        if (!p.exists || !p.active) revert PeriodInactive();
        if (block.timestamp < p.start || block.timestamp > p.end) revert PeriodOutOfWindow();

        RepoRoot memory r = repoRoots[rootId];
        if (!r.exists) revert UnknownRoot();
        if (!r.enabled) revert RootDisabled();
        if (r.periodId != periodId) revert RootPeriodMismatch();

        if (p.claimedCount >= p.maxClaims) revert PeriodClaimCapReached();
        if (usedNullifiers[nullifier]) revert NullifierUsed();
        if (address(this).balance < p.fixedPayoutAmount) revert InsufficientVaultBalance();

        if (currentVerifier == address(0)) revert VerifierNotSet();

        // Decode + cross-check public values BEFORE invoking the verifier.
        // The struct layout matches `PublicValuesStruct` in `lib/src/public_values.rs`.
        if (publicValues.length == 0) revert PublicValuesWrongLength();
        (
            bytes32 pvRootId,
            bytes32 pvRepoSetRoot,
            uint256 pvPeriodId,
            address pvRecipient,
            uint64 pvClaimIndex,
            uint256 pvFixedPayoutAmount,
            bytes32 pvNullifier,
            uint256 pvChainId,
            address pvContractAddress
        ) = abi.decode(
            publicValues,
            (bytes32, bytes32, uint256, address, uint64, uint256, bytes32, uint256, address)
        );

        if (pvRootId != rootId) revert PublicValuesMismatch("rootId");
        if (pvRepoSetRoot != r.repoSetRoot) revert PublicValuesMismatch("repoSetRoot");
        if (pvPeriodId != periodId) revert PublicValuesMismatch("periodId");
        if (pvRecipient != recipient) revert PublicValuesMismatch("recipient");
        if (pvClaimIndex != claimIndex) revert PublicValuesMismatch("claimIndex");
        if (pvFixedPayoutAmount != p.fixedPayoutAmount) revert PublicValuesMismatch("fixedPayoutAmount");
        if (pvNullifier != nullifier) revert PublicValuesMismatch("nullifier");
        if (pvChainId != block.chainid) revert PublicValuesMismatch("chainId");
        if (pvContractAddress != address(this)) revert PublicValuesMismatch("contractAddress");

        // SP1 verification — reverts on failure.
        ISP1Verifier(currentVerifier).verifyProof(programVKey, publicValues, proofBytes);

        // Effects.
        usedNullifiers[nullifier] = true;
        // Re-read storage Period and bump claimedCount (the local `p` was a
        // memory copy so we have to write back to the mapping directly).
        unchecked {
            periods[periodId].claimedCount = p.claimedCount + 1;
        }

        // Interaction.
        (bool ok,) = payable(recipient).call{value: p.fixedPayoutAmount}("");
        if (!ok) revert PayoutFailed();

        emit Claimed(rootId, periodId, recipient, claimIndex, nullifier, p.fixedPayoutAmount);
    }

    // ---------------------------------------------------------------------
    // Views
    // ---------------------------------------------------------------------
    function vaultBalance() external view returns (uint256) {
        return address(this).balance;
    }

    function isNullifierUsed(bytes32 nullifier) external view returns (bool) {
        return usedNullifiers[nullifier];
    }
}
