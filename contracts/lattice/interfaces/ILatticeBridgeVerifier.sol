// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

/// @title ILatticeBridgeVerifier
/// @notice Interface for the LatticeBridge On-Chain Verifier
/// @dev Verifies aggregated LatticeFold proofs through a 3-step pipeline:
///      1. FRI commitment verification (Layer 1, Mersenne-61)
///      2. NIFS decider verification (Layer 2, Goldilocks)
///      3. Ajtai commitment verification (witness well-formedness)
///
/// Architecture:
///   - FRI Field: Mersenne-61 (p = 2^61 - 1)
///   - NIFS Field: Goldilocks (p = 2^64 - 2^32 + 1)
///   - Merkle Hash: keccak256 (EVM-native, ~36 gas per hash, PQ-secure)
///   - Commitments: Ajtai (Module-SIS) over cyclotomic ring R_q
///   - Security: 128-bit post-quantum
///
/// Verification Modes:
///   - verify(bytes): Binary packed proof (FRI only, legacy)
///   - verifyBridgeProof(BridgeProof): Full structured verification (FRI + NIFS + Ajtai)
///
/// Binary Proof Layout:
///   [0..8)       Header: version(4) + numQueries(2) + numLayers(1) + flags(1)
///   [8..40)      FRI Merkle root: keccak256 digest (32 bytes)
///   [40..N)      FRI Queries × numQueries:
///                  Each: index(8) + value(8) + siblings(depth × 32)
///   [L-104..L)   Public Inputs: srcRoot(32) + dstRoot(32) + msgHash(32) + timestamp(8)
///
/// Merkle Tree Structure:
///   Leaf: keccak256(abi.encodePacked(0x00, uint64(value)))     — 9-byte preimage
///   Node: keccak256(abi.encodePacked(0x01, left, right))       — 65-byte preimage
///   Domain separators (0x00/0x01) prevent second-preimage attacks.
///   Keccak256 provides 128-bit quantum collision resistance (NIST SP 800-185).
///
/// @custom:security-contact security@latticebridge.xyz
interface ILatticeBridgeVerifier {
    // ═══════════════════════════════════════════════════════════════════════════
    // STRUCTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Header structure from binary proof bytes
    struct ProofHeader {
        uint32 version; // Protocol version (must be 1)
        uint16 numQueries; // Number of FRI queries (must be 24)
        uint8 numLayers; // Merkle tree depth (≤ 24)
        uint8 flags; // Reserved flags
    }

    /// @notice Public inputs for the bridge state transition
    struct PublicInputs {
        bytes32 srcRoot; // Source chain state root
        bytes32 dstRoot; // Destination chain state root
        bytes32 msgHash; // Hash of the bridged message
        uint64 timestamp; // Proof generation timestamp
    }

    /// @notice Verification result for view functions
    struct VerificationResult {
        bool success; // Whether verification passed
        bytes32 proofHash; // Unique proof identifier
        bytes32 publicInputsHash; // Hash of public inputs
        uint256 gasUsed; // Gas consumed by verification
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // EVENTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Emitted when a proof is successfully verified
    /// @param proofHash Unique hash of the verified proof
    /// @param srcRoot Source chain state root
    /// @param dstRoot Destination chain state root
    /// @param msgHash Hash of the bridged message
    /// @param timestamp Proof timestamp
    /// @param verifier Address that submitted verification
    event ProofVerified(
        bytes32 indexed proofHash,
        bytes32 indexed srcRoot,
        bytes32 indexed dstRoot,
        bytes32 msgHash,
        uint64 timestamp,
        address verifier
    );

    /// @notice Emitted when a proof verification fails
    /// @param proofHash Hash of the failed proof
    /// @param reason Failure reason code
    event ProofRejected(bytes32 indexed proofHash, uint8 reason);

    /// @notice Emitted when configuration is updated
    /// @param admin New admin address
    /// @param paused New paused state
    event ConfigUpdated(address indexed admin, bool paused);

    // ═══════════════════════════════════════════════════════════════════════════
    // ERRORS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Proof has already been verified (replay protection)
    error ProofAlreadyVerified();

    /// @notice Proof version mismatch
    error InvalidProtocolVersion(uint32 expected, uint32 actual);

    /// @notice Invalid number of FRI queries
    error InvalidNumQueries(uint16 expected, uint16 actual);

    /// @notice Invalid Merkle depth
    error InvalidMerkleDepth(uint8 expected, uint8 actual);

    /// @notice Field element exceeds modulus
    error ValueExceedsModulus(uint256 value);

    /// @notice FRI Merkle proof verification failed
    error FRIMerkleVerificationFailed(uint256 queryIndex);

    /// @notice NIFS verification failed
    error NIFSVerificationFailed();

    /// @notice Invalid LCCCS commitment (zero or wrong dimension)
    error InvalidLCCCSCommitment();

    /// @notice Invalid witness commitment structure
    error InvalidWitnessCommitment();

    /// @notice Timestamp not monotonically increasing
    error TimestampNotMonotonic(uint64 provided, uint64 last);

    /// @notice Proof data too short
    error InsufficientProofData(uint256 expected, uint256 actual);

    /// @notice Contract is paused
    error ContractPaused();

    /// @notice Caller is not admin
    error NotAdmin();

    // ═══════════════════════════════════════════════════════════════════════════
    // VERIFICATION FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify a binary packed proof (FRI verification only)
    /// @dev Legacy entry point. For full cryptographic verification
    ///      (FRI + NIFS + Ajtai), use verifyBridgeProof() instead.
    /// @param proof Raw proof bytes (packed binary format)
    /// @return success True if verification passed
    /// @return proofHash Unique hash of the proof for deduplication
    function verify(
        bytes calldata proof
    ) external returns (bool success, bytes32 proofHash);

    /// @notice Verify a binary proof without state changes (view function)
    /// @param proof Raw proof bytes
    /// @return result Detailed verification result
    function verifyView(
        bytes calldata proof
    ) external view returns (VerificationResult memory result);

    /// @notice Check if a proof has already been verified
    /// @param proofHash Hash of the proof to check
    /// @return verified True if proof was previously verified
    function isProofVerified(
        bytes32 proofHash
    ) external view returns (bool verified);

    // ═══════════════════════════════════════════════════════════════════════════
    // PROOF PARSING (View Functions)
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Extract and validate proof header from binary proof
    /// @param proof Raw proof bytes
    /// @return header Parsed header structure
    function parseHeader(
        bytes calldata proof
    ) external pure returns (ProofHeader memory header);

    /// @notice Extract public inputs from end of binary proof
    /// @param proof Raw proof bytes
    /// @return inputs Parsed public inputs
    function parsePublicInputs(
        bytes calldata proof
    ) external pure returns (PublicInputs memory inputs);

    /// @notice Compute proof hash for deduplication
    /// @param proof Raw proof bytes
    /// @return proofHash Keccak256 hash of the proof
    function computeProofHash(
        bytes calldata proof
    ) external pure returns (bytes32 proofHash);

    // ═══════════════════════════════════════════════════════════════════════════
    // ADMIN FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Pause the verifier (emergency)
    function pause() external;

    /// @notice Unpause the verifier
    function unpause() external;

    /// @notice Transfer admin role
    /// @param newAdmin New admin address
    function transferAdmin(address newAdmin) external;

    // ═══════════════════════════════════════════════════════════════════════════
    // VIEW FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Get the field modulus (Mersenne-61)
    /// @return modulus The prime p = 2^61 - 1
    function fieldModulus() external pure returns (uint256 modulus);

    /// @notice Get protocol version
    /// @return version Current protocol version
    function protocolVersion() external pure returns (uint32 version);

    /// @notice Get required number of FRI queries
    /// @return queries Number of queries (24)
    function numFRIQueries() external pure returns (uint16 queries);

    /// @notice Get maximum Merkle depth
    /// @return depth Max Merkle depth (24)
    function maxMerkleDepth() external pure returns (uint8 depth);

    /// @notice Get last verified timestamp for a chain pair
    /// @param srcChainId Source chain ID
    /// @param dstChainId Destination chain ID
    /// @return timestamp Last verified timestamp
    function lastVerifiedTimestamp(
        uint256 srcChainId,
        uint256 dstChainId
    ) external view returns (uint64 timestamp);

    /// @notice Check if contract is paused
    /// @return paused True if paused
    function isPaused() external view returns (bool paused);

    /// @notice Get admin address
    /// @return admin Current admin address
    function admin() external view returns (address admin);
}
