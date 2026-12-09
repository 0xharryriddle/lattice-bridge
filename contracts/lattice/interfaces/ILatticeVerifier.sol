// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

/// @title ILatticeVerifier
/// @notice Interface for the Split-Verifier (Hybrid Optimistic Verifier)
/// @dev Implements a 4-phase verification flow:
///      1. Commit - Submit proof hash and bond
///      2. Challenge - Anyone can challenge during window
///      3. Respond - Prover reveals sparse row data
///      4. Finalize - Proof accepted or rejected
///
/// @custom:security-contact security@latticebridge.xyz
interface ILatticeVerifier {
    // ═══════════════════════════════════════════════════════════════════════════
    // STRUCTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Proof commitment data returned by view functions
    struct CommitmentView {
        bytes32 publicInputHash;
        address submitter;
        uint256 timestamp;
        uint8 state;
        uint8 challengeRound;
        uint256 bond;
    }

    /// @notice Challenge data returned by view functions
    struct ChallengeView {
        address challenger;
        uint256 rowIndex;
        uint256 timestamp;
        uint256 bond;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // PHASE 1: COMMIT
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Submit a proof commitment with bond
    /// @dev Starts the challenge window timer
    /// @param proofHash Hash of the full LatticeFold proof
    /// @param publicInputHash Hash of the public inputs
    /// @param matrixCommitment Merkle root of the matrix A
    /// @param witnessCommitment Merkle root of the witness vector z
    /// @param targetCommitment Merkle root of the target vector t
    function commitProof(
        bytes32 proofHash,
        bytes32 publicInputHash,
        bytes32 matrixCommitment,
        bytes32 witnessCommitment,
        bytes32 targetCommitment
    )
        external
        payable;

    // ═══════════════════════════════════════════════════════════════════════════
    // PHASE 2: CHALLENGE
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Challenge a committed proof by specifying a row to verify
    /// @dev Challenger must provide bond; row index is deterministically derived
    /// @param proofHash The proof hash to challenge
    function challengeProof(bytes32 proofHash) external payable;

    /// @notice Challenge with a specific row index (for testing/research)
    /// @dev In production, row index should be derived from block hash
    /// @param proofHash The proof hash to challenge
    /// @param rowIndex The specific row index to verify
    function challengeProofWithRow(bytes32 proofHash, uint256 rowIndex) external payable;

    // ═══════════════════════════════════════════════════════════════════════════
    // PHASE 3: RESPOND
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Respond to a challenge with sparse row data
    /// @dev Only the original proof submitter can respond
    /// @param proofHash The proof hash being challenged
    /// @param sparseIndices Non-zero column indices in the challenged row
    /// @param sparseValues Values at those indices
    /// @param witnessVector The full witness vector z
    /// @param expectedResult The expected value t[rowIndex]
    function respondToChallenge(
        bytes32 proofHash,
        uint256[] calldata sparseIndices,
        uint256[] calldata sparseValues,
        uint256[] calldata witnessVector,
        uint256 expectedResult
    )
        external;

    // ═══════════════════════════════════════════════════════════════════════════
    // PHASE 4: FINALIZE
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Finalize a proof after challenge window expires
    /// @dev Can only be called if:
    ///      - Challenge window expired with no challenge, OR
    ///      - All challenges were successfully answered
    /// @param proofHash The proof hash to finalize
    function finalizeProof(bytes32 proofHash) external;

    /// @notice Reject a proof that failed to respond to challenge
    /// @dev Can be called by challenger after response deadline
    /// @param proofHash The proof hash to reject
    function rejectProof(bytes32 proofHash) external;

    // ═══════════════════════════════════════════════════════════════════════════
    // VIEW FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Get commitment data for a proof
    /// @param proofHash The proof hash to query
    /// @return The commitment data
    function getCommitment(bytes32 proofHash) external view returns (CommitmentView memory);

    /// @notice Get active challenge data for a proof
    /// @param proofHash The proof hash to query
    /// @return The challenge data
    function getChallenge(bytes32 proofHash) external view returns (ChallengeView memory);

    /// @notice Check if a proof is finalized
    /// @param proofHash The proof hash to check
    /// @return True if the proof is finalized (verified)
    function isProofFinalized(bytes32 proofHash) external view returns (bool);

    /// @notice Get remaining time in challenge window
    /// @param proofHash The proof hash to check
    /// @return Remaining seconds, or 0 if expired
    function getChallengeWindowRemaining(bytes32 proofHash) external view returns (uint256);

    /// @notice Get the deterministic row index for a challenge
    /// @dev Derived from block hash and proof hash
    /// @param proofHash The proof hash
    /// @return The row index (0 to DIMENSION-1)
    function getChallengeRowIndex(bytes32 proofHash) external view returns (uint256);

    // ═══════════════════════════════════════════════════════════════════════════
    // ADMIN FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Update the challenge window duration
    /// @param newWindow New duration in seconds
    function setChallengeWindow(uint32 newWindow) external;

    /// @notice Update the minimum bond amount
    /// @param newMinBond New minimum bond in wei
    function setMinBond(uint256 newMinBond) external;

    /// @notice Emergency pause the contract
    function pause() external;

    /// @notice Unpause the contract
    function unpause() external;
}
