// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { LatticeStorage } from "./LatticeStorage.sol";
import { ILatticeVerifier } from "./interfaces/ILatticeVerifier.sol";
import { GoldilocksMath } from "./libraries/GoldilocksMath.sol";
import { VectorOps } from "./libraries/VectorOps.sol";

/// @title LatticeVerifier
/// @notice Split-Verifier (Hybrid Optimistic Verifier) for LatticeFold proofs
/// @dev Implements a 4-phase verification flow to stay within EVM gas limits:
///      1. Commit (~100k gas) - Submit proof hash and bond
///      2. Challenge (~50k gas) - Anyone can challenge during window
///      3. Respond (~200k gas) - Prover reveals sparse row data
///      4. Finalize (~30k gas) - Proof accepted or rejected
///
/// Gas Optimization Strategy:
///   - Full verification would cost >20M gas (exceeds block limit)
///   - Split-Verifier reduces to O(N) operations via sparse row checks
///   - Uses Goldilocks field arithmetic with Yul assembly
///   - Packed storage to minimize SSTORE costs
///
/// Security Model:
///   - Economic security via bonds (prover and challenger)
///   - Challenge window allows fraud detection
///   - Deterministic row selection prevents gaming
///   - Multiple challenge rounds for higher confidence
///
/// @custom:security-contact security@latticebridge.xyz
contract LatticeVerifier is LatticeStorage, ILatticeVerifier {
    using GoldilocksMath for uint256;

    // ═══════════════════════════════════════════════════════════════════════════
    // CONSTANTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Response deadline after challenge (4 hours)
    uint256 internal constant RESPONSE_DEADLINE = 4 hours;

    /// @notice Challenger bond multiplier (must provide 50% of prover bond)
    uint256 internal constant CHALLENGER_BOND_RATIO = 50;

    // ═══════════════════════════════════════════════════════════════════════════
    // CONSTRUCTOR
    // ═══════════════════════════════════════════════════════════════════════════

    constructor(address admin_) {
        config = Config({
            challengeWindow: uint32(DEFAULT_CHALLENGE_WINDOW),
            minBondScaled: uint64(MIN_BOND / 1e15),
            paused: false,
            admin: admin_
        });
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // PHASE 1: COMMIT
    // ═══════════════════════════════════════════════════════════════════════════

    /// @inheritdoc ILatticeVerifier
    function commitProof(
        bytes32 proofHash,
        bytes32 publicInputHash,
        bytes32 matrixCommitment,
        bytes32 witnessCommitment,
        bytes32 targetCommitment
    )
        external
        payable
        whenNotPaused
    {
        // Check proof doesn't already exist
        if (commitments[proofHash].state != ProofState.None) {
            revert ProofAlreadyExists();
        }

        // Validate bond
        uint256 minBond = _unscaleBond(uint40(config.minBondScaled));
        if (msg.value < minBond) {
            revert InsufficientBond(msg.value, minBond);
        }

        // Store commitment (packed into 2 slots)
        commitments[proofHash] = Commitment({
            publicInputHash: publicInputHash,
            submitter: msg.sender,
            timestamp: uint40(block.timestamp),
            state: ProofState.Committed,
            challengeRound: 0,
            bondScaled: _scaleBond(msg.value)
        });

        // Store vector commitments
        matrixCommitments[proofHash] = matrixCommitment;
        witnessCommitments[proofHash] = witnessCommitment;
        targetCommitments[proofHash] = targetCommitment;

        emit ProofCommitted(proofHash, msg.sender, publicInputHash, msg.value, block.timestamp);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // PHASE 2: CHALLENGE
    // ═══════════════════════════════════════════════════════════════════════════

    /// @inheritdoc ILatticeVerifier
    function challengeProof(bytes32 proofHash) external payable whenNotPaused proofExists(proofHash) {
        // Derive deterministic row index from block data
        uint256 rowIndex = _deriveRowIndex(proofHash);
        _challenge(proofHash, rowIndex);
    }

    /// @inheritdoc ILatticeVerifier
    function challengeProofWithRow(
        bytes32 proofHash,
        uint256 rowIndex
    )
        external
        payable
        whenNotPaused
        proofExists(proofHash)
    {
        if (rowIndex >= DIMENSION) {
            revert InvalidRowIndex(rowIndex, DIMENSION);
        }
        _challenge(proofHash, rowIndex);
    }

    /// @dev Internal challenge logic
    function _challenge(bytes32 proofHash, uint256 rowIndex) internal {
        Commitment storage commitment = commitments[proofHash];

        // Must be in Committed or Responded state
        if (commitment.state != ProofState.Committed && commitment.state != ProofState.Responded) {
            revert InvalidProofState(commitment.state, ProofState.Committed);
        }

        // Check challenge window is still active
        if (!_isChallengeWindowActive(proofHash)) {
            revert ChallengeWindowExpired();
        }

        // Check no active challenge
        if (challenges[proofHash].challenger != address(0)) {
            revert ChallengeAlreadyExists();
        }

        // Validate challenger bond (50% of prover bond)
        uint256 proverBond = _unscaleBond(commitment.bondScaled);
        uint256 requiredBond = (proverBond * CHALLENGER_BOND_RATIO) / 100;
        if (msg.value < requiredBond) {
            revert InsufficientBond(msg.value, requiredBond);
        }

        // Store challenge
        challenges[proofHash] = Challenge({
            challenger: msg.sender,
            rowIndex: uint24(rowIndex),
            timestamp: uint40(block.timestamp),
            bondScaled: uint32(msg.value / 1e15)
        });

        // Update state
        commitment.state = ProofState.Challenged;
        commitment.challengeRound += 1;

        emit ProofChallenged(proofHash, msg.sender, rowIndex, msg.value, block.timestamp);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // PHASE 3: RESPOND
    // ═══════════════════════════════════════════════════════════════════════════

    /// @inheritdoc ILatticeVerifier
    function respondToChallenge(
        bytes32 proofHash,
        uint256[] calldata sparseIndices,
        uint256[] calldata sparseValues,
        uint256[] calldata witnessVector,
        uint256 expectedResult
    )
        external
        whenNotPaused
        proofExists(proofHash)
        inState(proofHash, ProofState.Challenged)
    {
        _processResponse(proofHash, sparseIndices, sparseValues, witnessVector, expectedResult);
    }

    /// @dev Internal function to process challenge response (avoids stack too deep)
    function _processResponse(
        bytes32 proofHash,
        uint256[] calldata sparseIndices,
        uint256[] calldata sparseValues,
        uint256[] calldata witnessVector,
        uint256 expectedResult
    )
        internal
    {
        // Cache storage pointers
        address submitter = commitments[proofHash].submitter;
        uint40 challengeTimestamp = challenges[proofHash].timestamp;
        address challenger = challenges[proofHash].challenger;

        // Only submitter can respond
        if (msg.sender != submitter) {
            revert OnlySubmitter();
        }

        // Check response deadline
        if (block.timestamp > challengeTimestamp + RESPONSE_DEADLINE) {
            revert ChallengeWindowExpired();
        }

        // Verify the sparse row check
        uint256 computedResult = VectorOps.sparseDotProduct(sparseIndices, sparseValues, witnessVector);
        bool passed = computedResult == expectedResult;

        // Store response
        responses[proofHash] = Response({
            responseHash: keccak256(abi.encode(sparseIndices, sparseValues)),
            computedResult: computedResult,
            expectedResult: expectedResult,
            timestamp: uint40(block.timestamp)
        });

        if (passed) {
            _handlePassedChallenge(proofHash, submitter, challenger);
        } else {
            _handleFailedChallenge(proofHash, submitter, challenger);
        }

        emit ChallengeResponded(proofHash, computedResult, expectedResult, passed, block.timestamp);
    }

    /// @dev Handles successful challenge response
    function _handlePassedChallenge(bytes32 proofHash, address submitter, address challenger) internal {
        // Verification passed - update state
        commitments[proofHash].state = ProofState.Responded;

        // Return challenger's bond to prover (slashed)
        uint256 challengerBond = uint256(challenges[proofHash].bondScaled) * 1e15;
        _transferBond(submitter, challengerBond);
        emit BondSlashed(proofHash, challenger, submitter, challengerBond);

        // Clear challenge for potential next round
        delete challenges[proofHash];
    }

    /// @dev Handles failed challenge response
    function _handleFailedChallenge(bytes32 proofHash, address submitter, address challenger) internal {
        // Verification failed - reject proof
        commitments[proofHash].state = ProofState.Rejected;

        // Return prover's bond to challenger (slashed)
        uint256 proverBond = _unscaleBond(commitments[proofHash].bondScaled);
        _transferBond(challenger, proverBond);
        emit BondSlashed(proofHash, submitter, challenger, proverBond);

        emit ProofRejected(proofHash, challenger, "Response verification failed", block.timestamp);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // PHASE 4: FINALIZE
    // ═══════════════════════════════════════════════════════════════════════════

    /// @inheritdoc ILatticeVerifier
    function finalizeProof(bytes32 proofHash) external whenNotPaused proofExists(proofHash) {
        Commitment storage commitment = commitments[proofHash];

        // Must be in Committed or Responded state
        if (commitment.state != ProofState.Committed && commitment.state != ProofState.Responded) {
            revert InvalidProofState(commitment.state, ProofState.Committed);
        }

        // Challenge window must be expired
        if (_isChallengeWindowActive(proofHash)) {
            revert ChallengeWindowActive(_challengeWindowRemaining(proofHash));
        }

        // No active challenge must exist
        if (challenges[proofHash].challenger != address(0)) {
            revert ChallengeAlreadyExists();
        }

        // Finalize
        commitment.state = ProofState.Finalized;

        // Return prover's bond
        uint256 proverBond = _unscaleBond(commitment.bondScaled);
        _transferBond(commitment.submitter, proverBond);
        emit BondReturned(proofHash, commitment.submitter, proverBond);

        emit ProofFinalized(proofHash, commitment.submitter, block.timestamp);
    }

    /// @inheritdoc ILatticeVerifier
    function rejectProof(bytes32 proofHash) external whenNotPaused proofExists(proofHash) {
        Commitment storage commitment = commitments[proofHash];
        Challenge storage challenge = challenges[proofHash];

        // Must be in Challenged state
        if (commitment.state != ProofState.Challenged) {
            revert InvalidProofState(commitment.state, ProofState.Challenged);
        }

        // Only challenger can reject
        if (msg.sender != challenge.challenger) {
            revert OnlySubmitter();
        }

        // Response deadline must have passed
        if (block.timestamp <= challenge.timestamp + RESPONSE_DEADLINE) {
            revert ChallengeWindowActive(challenge.timestamp + RESPONSE_DEADLINE - block.timestamp);
        }

        // Reject proof
        commitment.state = ProofState.Rejected;

        // Slash prover's bond to challenger
        uint256 proverBond = _unscaleBond(commitment.bondScaled);
        _transferBond(challenge.challenger, proverBond);
        emit BondSlashed(proofHash, commitment.submitter, challenge.challenger, proverBond);

        // Return challenger's bond
        uint256 challengerBond = uint256(challenge.bondScaled) * 1e15;
        _transferBond(challenge.challenger, challengerBond);
        emit BondReturned(proofHash, challenge.challenger, challengerBond);

        emit ProofRejected(proofHash, challenge.challenger, "Response deadline expired", block.timestamp);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // VIEW FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @inheritdoc ILatticeVerifier
    function getCommitment(bytes32 proofHash) external view returns (CommitmentView memory) {
        Commitment storage c = commitments[proofHash];
        return CommitmentView({
            publicInputHash: c.publicInputHash,
            submitter: c.submitter,
            timestamp: c.timestamp,
            state: uint8(c.state),
            challengeRound: c.challengeRound,
            bond: _unscaleBond(c.bondScaled)
        });
    }

    /// @inheritdoc ILatticeVerifier
    function getChallenge(bytes32 proofHash) external view returns (ChallengeView memory) {
        Challenge storage ch = challenges[proofHash];
        return ChallengeView({
            challenger: ch.challenger,
            rowIndex: ch.rowIndex,
            timestamp: ch.timestamp,
            bond: uint256(ch.bondScaled) * 1e15
        });
    }

    /// @inheritdoc ILatticeVerifier
    function isProofFinalized(bytes32 proofHash) external view returns (bool) {
        return commitments[proofHash].state == ProofState.Finalized;
    }

    /// @inheritdoc ILatticeVerifier
    function getChallengeWindowRemaining(bytes32 proofHash) external view returns (uint256) {
        return _challengeWindowRemaining(proofHash);
    }

    /// @inheritdoc ILatticeVerifier
    function getChallengeRowIndex(bytes32 proofHash) external view returns (uint256) {
        return _deriveRowIndex(proofHash);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // ADMIN FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @inheritdoc ILatticeVerifier
    function setChallengeWindow(uint32 newWindow) external onlyAdmin {
        config.challengeWindow = newWindow;
    }

    /// @inheritdoc ILatticeVerifier
    function setMinBond(uint256 newMinBond) external onlyAdmin {
        config.minBondScaled = uint64(newMinBond / 1e15);
    }

    /// @inheritdoc ILatticeVerifier
    function pause() external onlyAdmin {
        config.paused = true;
    }

    /// @inheritdoc ILatticeVerifier
    function unpause() external onlyAdmin {
        config.paused = false;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // INTERNAL HELPERS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Derives deterministic row index from block data
    /// @dev Uses prevrandao for randomness (post-merge)
    function _deriveRowIndex(bytes32 proofHash) internal view returns (uint256) {
        // Use prevrandao (block.difficulty post-merge) + proof hash for determinism
        bytes32 seed = keccak256(abi.encode(block.prevrandao, proofHash, block.number));
        return uint256(seed) % DIMENSION;
    }

    /// @notice Transfers ETH bond to recipient
    function _transferBond(address recipient, uint256 amount) internal {
        if (amount > 0) {
            (bool success,) = recipient.call{ value: amount }("");
            require(success, "Bond transfer failed");
        }
    }

    /// @notice Receive function to accept ETH
    receive() external payable { }
}
