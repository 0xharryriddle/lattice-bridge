// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

/// @title LatticeStorage
/// @notice Storage layout for the Split-Verifier state machine
/// @dev Uses packed structs to minimize SSTORE costs (~20k gas per slot)
///
/// Storage Layout:
///   - Slot 0: commitments mapping
///   - Slot 1: challenges mapping
///   - Slot 2: responses mapping
///   - Slot 3: proofStates mapping
///   - Slot 4: config (packed)
///
/// @custom:security-contact security@latticebridge.xyz
abstract contract LatticeStorage {
    // ═══════════════════════════════════════════════════════════════════════════
    // CONSTANTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice The Goldilocks prime: p = 2^64 - 2^32 + 1
    uint256 internal constant GOLDILOCKS_PRIME = 0xFFFFFFFF00000001;

    /// @notice Vector dimension for LatticeFold (N = 2048)
    uint256 internal constant DIMENSION = 2048;

    /// @notice Default challenge window duration (24 hours)
    uint256 internal constant DEFAULT_CHALLENGE_WINDOW = 24 hours;

    /// @notice Minimum bond required to submit a proof commitment
    uint256 internal constant MIN_BOND = 0.1 ether;

    /// @notice Maximum number of challenge rounds before auto-finalization
    uint256 internal constant MAX_CHALLENGE_ROUNDS = 3;

    // ═══════════════════════════════════════════════════════════════════════════
    // ENUMS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Proof lifecycle states
    /// @dev Packed into uint8 for storage efficiency
    enum ProofState {
        /// @notice Proof does not exist
        None,
        /// @notice Proof commitment submitted, awaiting challenge window
        Committed,
        /// @notice Challenge issued, awaiting prover response
        Challenged,
        /// @notice Prover responded to challenge
        Responded,
        /// @notice Proof successfully finalized (verified)
        Finalized,
        /// @notice Proof rejected (failed challenge or slashed)
        Rejected
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // STRUCTS (Packed for gas efficiency)
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Proof commitment data
    /// @dev Packed into 2 storage slots
    ///      Slot 1: publicInputHash (32 bytes)
    ///      Slot 2: submitter (20) + timestamp (5) + state (1) + challengeRound (1) + padding (5)
    struct Commitment {
        /// @notice Hash of public inputs for the proof
        bytes32 publicInputHash;
        /// @notice Address that submitted the proof commitment
        address submitter;
        /// @notice Block timestamp when commitment was made
        uint40 timestamp;
        /// @notice Current state of the proof
        ProofState state;
        /// @notice Current challenge round (0-indexed)
        uint8 challengeRound;
        /// @notice Bond amount deposited by submitter (in wei, scaled by 1e15)
        uint40 bondScaled; // Actual bond = bondScaled * 1e15 (supports up to ~1100 ETH)
    }

    /// @notice Challenge data for a specific proof
    /// @dev Packed into 1 storage slot
    ///      Slot: challenger (20) + rowIndex (3) + timestamp (5) + bondScaled (4)
    struct Challenge {
        /// @notice Address that issued the challenge
        address challenger;
        /// @notice Row index to verify (0 to DIMENSION-1)
        uint24 rowIndex;
        /// @notice Block timestamp when challenge was issued
        uint40 timestamp;
        /// @notice Challenger's bond (scaled by 1e15)
        uint32 bondScaled;
    }

    /// @notice Response data for a challenge
    /// @dev Variable size due to vector elements; store hash + metadata
    struct Response {
        /// @notice Hash of the response vector elements
        bytes32 responseHash;
        /// @notice Computed result of the sparse row check
        uint256 computedResult;
        /// @notice Expected result from the public input
        uint256 expectedResult;
        /// @notice Block timestamp when response was submitted
        uint40 timestamp;
    }

    /// @notice Global configuration (packed into 1 slot)
    /// @dev Slot: challengeWindow (4) + minBond (8) + paused (1) + padding (19)
    struct Config {
        /// @notice Duration of challenge window in seconds
        uint32 challengeWindow;
        /// @notice Minimum bond required (scaled by 1e15)
        uint64 minBondScaled;
        /// @notice Emergency pause flag
        bool paused;
        /// @notice Address authorized to update config
        address admin;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // STORAGE
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Mapping from proof hash to commitment data
    /// @dev proofHash = keccak256(abi.encode(LatticeFoldProof))
    mapping(bytes32 => Commitment) internal commitments;

    /// @notice Mapping from proof hash to active challenge
    mapping(bytes32 => Challenge) internal challenges;

    /// @notice Mapping from proof hash to challenge response
    mapping(bytes32 => Response) internal responses;

    /// @notice Global configuration
    Config internal config;

    /// @notice Mapping from proof hash to the structured matrix A commitment
    /// @dev For sparse verification, we store merkle root of A's rows
    mapping(bytes32 => bytes32) internal matrixCommitments;

    /// @notice Mapping from proof hash to the witness vector z commitment
    mapping(bytes32 => bytes32) internal witnessCommitments;

    /// @notice Mapping from proof hash to the target vector t commitment
    mapping(bytes32 => bytes32) internal targetCommitments;

    // ═══════════════════════════════════════════════════════════════════════════
    // EVENTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Emitted when a proof commitment is submitted
    event ProofCommitted(
        bytes32 indexed proofHash, address indexed submitter, bytes32 publicInputHash, uint256 bond, uint256 timestamp
    );

    /// @notice Emitted when a challenge is issued
    event ProofChallenged(
        bytes32 indexed proofHash, address indexed challenger, uint256 rowIndex, uint256 bond, uint256 timestamp
    );

    /// @notice Emitted when a challenge response is submitted
    event ChallengeResponded(
        bytes32 indexed proofHash, uint256 computedResult, uint256 expectedResult, bool passed, uint256 timestamp
    );

    /// @notice Emitted when a proof is finalized (accepted)
    event ProofFinalized(bytes32 indexed proofHash, address indexed submitter, uint256 timestamp);

    /// @notice Emitted when a proof is rejected
    event ProofRejected(bytes32 indexed proofHash, address indexed challenger, string reason, uint256 timestamp);

    /// @notice Emitted when bonds are slashed
    event BondSlashed(
        bytes32 indexed proofHash, address indexed slashedParty, address indexed recipient, uint256 amount
    );

    /// @notice Emitted when bonds are returned
    event BondReturned(bytes32 indexed proofHash, address indexed recipient, uint256 amount);

    // ═══════════════════════════════════════════════════════════════════════════
    // ERRORS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Proof with this hash already exists
    error ProofAlreadyExists();

    /// @notice Proof does not exist
    error ProofNotFound();

    /// @notice Invalid proof state for this operation
    error InvalidProofState(ProofState current, ProofState expected);

    /// @notice Insufficient bond amount
    error InsufficientBond(uint256 provided, uint256 required);

    /// @notice Challenge window has not elapsed
    error ChallengeWindowActive(uint256 remaining);

    /// @notice Challenge window has expired
    error ChallengeWindowExpired();

    /// @notice Only the original submitter can respond
    error OnlySubmitter();

    /// @notice Only admin can perform this action
    error OnlyAdmin();

    /// @notice Contract is paused
    error ContractPaused();

    /// @notice Invalid row index for challenge
    error InvalidRowIndex(uint256 provided, uint256 max);

    /// @notice Challenge already exists for this proof
    error ChallengeAlreadyExists();

    /// @notice Response verification failed
    error ResponseVerificationFailed();

    /// @notice Invalid field element (>= p)
    error InvalidFieldElement(uint256 value);

    /// @notice Vector length mismatch
    error VectorLengthMismatch(uint256 expected, uint256 actual);

    // ═══════════════════════════════════════════════════════════════════════════
    // MODIFIERS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Ensures contract is not paused
    modifier whenNotPaused() {
        if (config.paused) revert ContractPaused();
        _;
    }

    /// @notice Ensures caller is admin
    modifier onlyAdmin() {
        if (msg.sender != config.admin) revert OnlyAdmin();
        _;
    }

    /// @notice Ensures proof exists
    modifier proofExists(bytes32 proofHash) {
        if (commitments[proofHash].state == ProofState.None) revert ProofNotFound();
        _;
    }

    /// @notice Ensures proof is in expected state
    modifier inState(bytes32 proofHash, ProofState expected) {
        ProofState current = commitments[proofHash].state;
        if (current != expected) revert InvalidProofState(current, expected);
        _;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // INTERNAL HELPERS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Scales a bond amount for storage (divide by 1e15)
    /// @param amount The amount in wei
    /// @return The scaled amount
    function _scaleBond(uint256 amount) internal pure returns (uint40) {
        return uint40(amount / 1e15);
    }

    /// @notice Unscales a bond amount from storage (multiply by 1e15)
    /// @param scaled The scaled amount
    /// @return The amount in wei
    function _unscaleBond(uint40 scaled) internal pure returns (uint256) {
        return uint256(scaled) * 1e15;
    }

    /// @notice Checks if challenge window is still active
    /// @param proofHash The proof hash to check
    /// @return True if challenge window is active
    function _isChallengeWindowActive(bytes32 proofHash) internal view returns (bool) {
        uint256 commitTime = commitments[proofHash].timestamp;
        return block.timestamp < commitTime + config.challengeWindow;
    }

    /// @notice Gets remaining time in challenge window
    /// @param proofHash The proof hash to check
    /// @return Remaining seconds, or 0 if expired
    function _challengeWindowRemaining(bytes32 proofHash) internal view returns (uint256) {
        uint256 commitTime = commitments[proofHash].timestamp;
        uint256 deadline = commitTime + config.challengeWindow;
        if (block.timestamp >= deadline) return 0;
        return deadline - block.timestamp;
    }
}
