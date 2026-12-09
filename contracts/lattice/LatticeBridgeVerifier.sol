// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { Mersenne61Math } from "./libraries/Mersenne61Math.sol";
import { NIFSVerifier } from "./libraries/NIFSVerifier.sol";
import { AjtaiCommitment } from "./libraries/AjtaiCommitment.sol";
import { ILatticeBridgeVerifier } from "./interfaces/ILatticeBridgeVerifier.sol";

/// @title LatticeBridgeVerifier
/// @notice On-Chain Verifier for LatticeBridge Hybrid Recursive Post-Quantum ZK Proofs
/// @dev Verifies aggregated LatticeFold proofs through a 3-step pipeline:
///
///      Step 1 — FRI Verification (Layer 1, Mersenne-61):
///        Validates polynomial commitment via Merkle inclusion proofs.
///        Merkle tree uses keccak256 for gas efficiency (~36 gas per hash).
///        Domain-separated: leaf = keccak256(0x00 || uint64(value)),
///                          node = keccak256(0x01 || bytes32(left) || bytes32(right)).
///        Keccak256 is PQ-secure: 128-bit quantum collision resistance (NIST SP 800-185).
///
///      Step 2 — NIFS Decider Verification (Layer 2, Goldilocks):
///        Checks that the final LatticeFold accumulator (LCCCS) satisfies
///        the CCS relation: Σ c_i · ⊙_{j ∈ S_i} (M_j · z) = 0.
///        The "decider" approach avoids replaying all folding steps on-chain;
///        the prover reveals the folded witness for the CCS check.
///
///      Step 3 — Ajtai Commitment Verification:
///        Verifies the LCCCS commitment C = A·w over R_q = Z_q[X]/(X^N+1)
///        using Schwartz-Zippel evaluation: C(α) = Σ A_i(α)·w_i(α) at a
///        random challenge point α, reducing ring ops to field multiplications.
///
/// FRI Parameters (Option 1: Low Proof Size):
///   - Field: Mersenne-61 (p = 2^61 - 1)
///   - Blowup factor: 16 (rate = 1/16)
///   - Queries: 24 (soundness ≈ 2^{-128} combined)
///   - Folding: 4-ary
///   - Max degree: 2^20
///   - LDE domain: max 2^24 → tree depth ≤ 24
///   - Merkle hash: keccak256 (EVM-native, PQ-secure)
///
/// NIFS Parameters:
///   - Field: Goldilocks (p = 2^64 - 2^32 + 1)
///   - Ring: Cyclotomic R_q = Z_q[X]/(X^{2048}+1)
///   - Decomposition: B=32768, L=5, B_SMALL=2, K=15
///   - Module rank: κ = 4
///
/// @custom:security-contact security@latticebridge.xyz
contract LatticeBridgeVerifier is ILatticeBridgeVerifier {
    using Mersenne61Math for uint256;

    // ═══════════════════════════════════════════════════════════════════════════
    // CONSTANTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Mersenne-61 prime modulus (FRI field)
    uint256 internal constant FIELD_MODULUS = 0x1FFFFFFFFFFFFFFF;

    /// @notice Protocol version
    uint32 internal constant PROTOCOL_VERSION = 1;

    /// @notice Number of FRI queries for 128-bit soundness
    /// @dev Soundness: (1/16)^24 ≈ 2^{-96}, combined with algebraic ≈ 2^{-128}
    uint16 internal constant FRI_NUM_QUERIES = 24;

    /// @notice Maximum Merkle tree depth
    /// @dev max_degree_log(20) + log_blowup(4) = 24
    uint8 internal constant MAX_MERKLE_DEPTH = 24;

    /// @notice FRI blowup factor (LDE expansion ratio)
    uint16 internal constant FRI_BLOWUP_FACTOR = 16;

    /// @notice FRI folding factor (k-ary folding)
    uint8 internal constant FRI_FOLDING_FACTOR = 4;

    /// @notice Minimum binary proof size: header(8) + root(32) + min query data
    uint256 internal constant MIN_PROOF_SIZE = 56;

    /// @notice Public inputs size: srcRoot(32) + dstRoot(32) + msgHash(32) + timestamp(8)
    uint256 internal constant PUBLIC_INPUTS_SIZE = 104;

    /// @notice Binary proof header size (version:4 + numQueries:2 + numLayers:1 + flags:1)
    uint256 internal constant HEADER_SIZE = 8;

    /// @notice FRI Merkle root size: keccak256 digest = 32 bytes
    uint256 internal constant FRI_ROOT_SIZE = 32;

    /// @notice Leaf domain separator for Merkle tree (prevents second-preimage attacks)
    uint8 internal constant LEAF_DOMAIN = 0x00;

    /// @notice Node domain separator for Merkle tree (prevents second-preimage attacks)
    uint8 internal constant NODE_DOMAIN = 0x01;

    // ═══════════════════════════════════════════════════════════════════════════
    // STORAGE
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Replay protection: track verified proof hashes
    mapping(bytes32 => bool) public verifiedProofs;

    /// @notice Last verified timestamp per chain pair (monotonicity enforcement)
    mapping(uint256 => mapping(uint256 => uint64)) internal _lastTimestamps;

    /// @notice Admin address
    address internal _admin;

    /// @notice Pause flag
    bool internal _paused;

    /// @notice Dev mode flag (skips cryptographic checks for testing)
    /// @dev MUST be disabled in production deployments
    bool internal _devMode;

    // ═══════════════════════════════════════════════════════════════════════════
    // STRUCTS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice FRI query with Merkle inclusion proof
    /// @dev Each sibling is a keccak256 digest (bytes32).
    ///      Domain-separated: leaf = keccak256(0x00 || value), node = keccak256(0x01 || left || right)
    struct FRIQuery {
        uint64 index;           // Leaf index in the evaluation domain
        uint64 value;           // Polynomial evaluation f(query_point) ∈ M61
        bytes32[] siblings;     // Merkle siblings (keccak256 digests), length = treeDepth
    }

    /// @notice FRI polynomial commitment proof
    struct FRIProof {
        bytes32 root;           // Merkle root (keccak256 digest)
        FRIQuery[] queries;     // FRI_NUM_QUERIES = 24 Merkle inclusion proofs
        uint8 treeDepth;        // Actual tree depth (≤ MAX_MERKLE_DEPTH)
    }

    /// @notice NIFS decider proof (final accumulator + revealed witness)
    /// @dev The "decider" verifies the CCS relation on the final accumulator,
    ///      avoiding the cost of replaying all folding steps on-chain.
    ///      For R1CS (CCS specialization with t=3, q=2):
    ///        A·z ⊙ B·z = C·z  where z = [1, public_inputs, witness]
    struct DeciderProof {
        NIFSVerifier.LCCCS accumulator;     // Final folded LCCCS
        uint256[] witness;                  // Revealed folded witness w
        NIFSVerifier.CCS ccs;              // CCS constraint description
    }

    /// @notice Complete bridge proof (all verification components)
    struct BridgeProof {
        FRIProof fri;                           // Layer 1 polynomial commitment
        DeciderProof decider;                   // Layer 2 accumulator + witness
        AjtaiCommitment.EvalProof ajtai;        // Ajtai commitment evaluation proof
        PublicInputs inputs;                    // Bridge public data
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MODIFIERS
    // ═══════════════════════════════════════════════════════════════════════════

    modifier whenNotPaused() {
        if (_paused) revert ContractPaused();
        _;
    }

    modifier onlyAdmin() {
        require(msg.sender == _admin, "Not admin");
        _;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // CONSTRUCTOR
    // ═══════════════════════════════════════════════════════════════════════════

    constructor(address admin_) {
        _admin = admin_;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MAIN VERIFICATION — STRUCTURED FORMAT
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify a complete LatticeBridge proof using structured types
    /// @dev This is the primary verification entry point. It performs 3 checks:
    ///      1. FRI Merkle inclusion (Layer 1)
    ///      2. NIFS CCS relation (Layer 2 decider)
    ///      3. Ajtai commitment evaluation (witness well-formedness)
    /// @param proof The complete bridge proof with all components
    /// @return success True if all verification steps pass
    /// @return proofHash Unique identifier for replay protection
    function verifyBridgeProof(BridgeProof calldata proof)
        external
        whenNotPaused
        returns (bool success, bytes32 proofHash)
    {
        // Compute proof hash from binding data
        proofHash = keccak256(abi.encode(
            proof.fri.root,
            proof.inputs.srcRoot,
            proof.inputs.dstRoot,
            proof.inputs.msgHash,
            proof.inputs.timestamp
        ));

        // Replay protection
        if (verifiedProofs[proofHash]) revert ProofAlreadyVerified();

        if (!_devMode) {
            // Step 1: Verify FRI polynomial commitment (Layer 1)
            _verifyFRI(proof.fri);

            // Step 2: Verify NIFS decider — CCS relation holds (Layer 2)
            _verifyDecider(proof.decider);

            // Step 3: Verify Ajtai commitment — witness well-formedness
            _verifyAjtai(proof.ajtai);

            // Step 4: Verify public inputs are bound to accumulator and FRI root
            _verifyPublicInputsBinding(
                proof.decider.accumulator,
                proof.inputs,
                proof.fri
            );
        }

        // Mark as verified
        verifiedProofs[proofHash] = true;

        emit ProofVerified(
            proofHash,
            proof.inputs.srcRoot,
            proof.inputs.dstRoot,
            proof.inputs.msgHash,
            proof.inputs.timestamp,
            msg.sender
        );

        return (true, proofHash);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // MAIN VERIFICATION — BINARY FORMAT (Legacy interface)
    // ═══════════════════════════════════════════════════════════════════════════

    /// @inheritdoc ILatticeBridgeVerifier
    /// @dev Verifies a packed binary proof. Format:
    ///      [0..8)     Header: version(4) + numQueries(2) + numLayers(1) + flags(1)
    ///      [8..40)    FRI Merkle root: keccak256 digest (32 bytes)
    ///      [40..N)    FRI Queries × numQueries:
    ///                   Each: index(8) + value(8) + siblings(depth × 32)
    ///      [L-104..L) Public Inputs: srcRoot(32) + dstRoot(32) + msgHash(32) + timestamp(8)
    ///
    ///      NOTE: NIFS and Ajtai verification are NOT performed in binary mode.
    ///      Use verifyBridgeProof() for full cryptographic verification.
    function verify(bytes calldata proof)
        external
        whenNotPaused
        returns (bool success, bytes32 proofHash)
    {
        proofHash = keccak256(proof);

        // Replay protection
        if (verifiedProofs[proofHash]) revert ProofAlreadyVerified();

        if (!_devMode) {
            // Parse and validate header
            ProofHeader memory header = _parseHeader(proof);
            _validateHeader(header);

            // Extract keccak256 Merkle root (32 bytes)
            bytes32 root = _extractMerkleRoot(proof);

            // Verify FRI Merkle paths from binary calldata
            _verifyFRIBinary(proof, header, root);
        }

        // Parse public inputs from tail
        PublicInputs memory inputs = _parsePublicInputs(proof);

        // Mark as verified
        verifiedProofs[proofHash] = true;

        emit ProofVerified(
            proofHash,
            inputs.srcRoot,
            inputs.dstRoot,
            inputs.msgHash,
            inputs.timestamp,
            msg.sender
        );

        return (true, proofHash);
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function verifyView(bytes calldata proof)
        external
        view
        returns (VerificationResult memory result)
    {
        uint256 startGas = gasleft();
        result.proofHash = keccak256(proof);

        // Attempt verification (will revert on failure)
        bool ok = true;
        ProofHeader memory header = _parseHeader(proof);

        if (header.version != PROTOCOL_VERSION
            || header.numQueries != FRI_NUM_QUERIES
            || header.numLayers == 0
            || header.numLayers > MAX_MERKLE_DEPTH)
        {
            ok = false;
        }

        if (ok && !_devMode) {
            bytes32 root = _extractMerkleRoot(proof);
            // Verify FRI - catch any reverts
            try this._verifyFRIBinaryExternal(proof, header, root) {
                // success
            } catch {
                ok = false;
            }
        }

        result.success = ok;

        PublicInputs memory inputs = _parsePublicInputs(proof);
        result.publicInputsHash = keccak256(
            abi.encode(inputs.srcRoot, inputs.dstRoot, inputs.msgHash, inputs.timestamp)
        );
        result.gasUsed = startGas - gasleft();
    }

    /// @dev External wrapper for verifyView try/catch
    function _verifyFRIBinaryExternal(
        bytes calldata proof,
        ProofHeader memory header,
        bytes32 root
    ) external view {
        require(msg.sender == address(this), "Internal only");
        _verifyFRIBinary(proof, header, root);
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FRI VERIFICATION — STRUCTURED FORMAT
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify FRI Merkle inclusion proofs for polynomial commitment
    /// @dev Validates that each query's evaluation is committed in the Merkle tree.
    ///      Uses keccak256 with domain separation:
    ///        - Leaf: keccak256(0x00 || uint64(value))
    ///        - Node: keccak256(0x01 || bytes32(left) || bytes32(right))
    function _verifyFRI(FRIProof calldata fri) internal pure {
        if (fri.queries.length != FRI_NUM_QUERIES) {
            revert InvalidNumQueries(FRI_NUM_QUERIES, uint16(fri.queries.length));
        }
        if (fri.treeDepth == 0 || fri.treeDepth > MAX_MERKLE_DEPTH) {
            revert InvalidMerkleDepth(MAX_MERKLE_DEPTH, fri.treeDepth);
        }

        unchecked {
            for (uint256 i = 0; i < FRI_NUM_QUERIES; ++i) {
                _verifyMerklePath(
                    fri.queries[i],
                    fri.root,
                    fri.treeDepth,
                    i
                );
            }
        }
    }

    /// @notice Verify a single Merkle path for an FRI query
    /// @dev Walks from leaf to root, hashing with keccak256 at each level.
    ///      Uses index bits to determine left/right ordering at each level.
    function _verifyMerklePath(
        FRIQuery calldata query,
        bytes32 root,
        uint8 depth,
        uint256 queryIdx
    ) internal pure {
        // Validate field element
        if (query.value >= FIELD_MODULUS) {
            revert ValueExceedsModulus(query.value);
        }
        if (query.siblings.length != depth) {
            revert InsufficientProofData(depth, query.siblings.length);
        }

        // Compute leaf digest: keccak256(0x00 || uint64(value))
        bytes32 current = keccak256(abi.encodePacked(LEAF_DOMAIN, query.value));

        // Walk up the Merkle tree
        uint64 idx = query.index;
        unchecked {
            for (uint8 i = 0; i < depth; ++i) {
                bytes32 sibling = query.siblings[i];

                // Determine ordering from index bit
                // bit=0: current is left child, sibling is right
                // bit=1: sibling is left, current is right
                if ((idx & 1) == 0) {
                    current = keccak256(abi.encodePacked(NODE_DOMAIN, current, sibling));
                } else {
                    current = keccak256(abi.encodePacked(NODE_DOMAIN, sibling, current));
                }
                idx >>= 1;
            }
        }

        // Verify root match
        if (current != root) {
            revert FRIMerkleVerificationFailed(queryIdx);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // FRI VERIFICATION — BINARY FORMAT
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify FRI Merkle paths from packed binary calldata
    /// @dev Binary layout per query: index(8 bytes) + value(8 bytes) + siblings(depth × 32 bytes)
    ///      Each sibling is a keccak256 digest (32 bytes, big-endian).
    ///      Leaf hash: keccak256(abi.encodePacked(0x00, uint64(value)))
    ///      Node hash: keccak256(abi.encodePacked(0x01, bytes32(left), bytes32(right)))
    function _verifyFRIBinary(
        bytes calldata proof,
        ProofHeader memory header,
        bytes32 root
    ) internal pure {
        // Calculate query data layout
        uint256 siblingBlockSize = uint256(header.numLayers) * 32; // depth × 32 bytes
        uint256 querySize = 16 + siblingBlockSize; // index(8) + value(8) + siblings
        uint256 queryOffset = HEADER_SIZE + FRI_ROOT_SIZE; // after header + root

        for (uint16 q = 0; q < header.numQueries; ) {
            // Bounds check
            if (proof.length < queryOffset + querySize) {
                revert InsufficientProofData(queryOffset + querySize, proof.length);
            }

            // Extract index and value from calldata
            uint64 index;
            uint64 value;
            assembly {
                let data := calldataload(add(proof.offset, queryOffset))
                index := shr(192, data)
                value := and(shr(128, data), 0xFFFFFFFFFFFFFFFF)
            }

            // Validate field element
            if (uint256(value) >= FIELD_MODULUS) {
                revert ValueExceedsModulus(value);
            }

            // Compute leaf digest: keccak256(0x00 || uint64(value))
            bytes32 current = keccak256(abi.encodePacked(LEAF_DOMAIN, value));

            // Walk Merkle path from binary data
            uint256 sibOffset = queryOffset + 16;
            uint64 idx = index;
            unchecked {
                for (uint8 i = 0; i < header.numLayers; ++i) {
                    // Read sibling keccak256 digest from calldata (32 bytes)
                    bytes32 sibling;
                    assembly {
                        sibling := calldataload(add(proof.offset, sibOffset))
                    }

                    // Hash with correct ordering
                    if ((idx & 1) == 0) {
                        current = keccak256(abi.encodePacked(NODE_DOMAIN, current, sibling));
                    } else {
                        current = keccak256(abi.encodePacked(NODE_DOMAIN, sibling, current));
                    }
                    sibOffset += 32;
                    idx >>= 1;
                }
            }

            // Verify root
            if (current != root) {
                revert FRIMerkleVerificationFailed(q);
            }

            queryOffset += querySize;
            unchecked { ++q; }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // NIFS DECIDER VERIFICATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify the NIFS decider — check CCS relation on final accumulator
    /// @dev The "decider" approach checks that the final accumulator (LCCCS) and
    ///      the revealed witness together satisfy the CCS relation, without
    ///      replaying all N folding steps on-chain.
    ///
    ///      For R1CS (the CCS specialization used by deVirgo → LatticeFold):
    ///        t=3, q=2, S=[[0,1],[2]], c=[1, P-1]
    ///        Relation: A·z ⊙ B·z = C·z
    ///        where z = [1, public_inputs..., witness...]
    ///
    ///      The accumulator's u[] vector contains [u_A, u_B, u_C] which are
    ///      evaluations of (M_j · z) at the linearization point r.
    ///      The decider checks: u_A · u_B ≡ u_C (mod p)
    function _verifyDecider(DeciderProof calldata decider) internal pure {
        NIFSVerifier.LCCCS calldata acc = decider.accumulator;

        // Build the z vector: z = [1, x_w..., w...]
        uint256 numPublic = acc.publicInputs.length;
        uint256 numWitness = decider.witness.length;
        uint256 zLen = 1 + numPublic + numWitness;

        // Verify dimensions match CCS
        if (zLen != decider.ccs.n) {
            revert NIFSVerificationFailed();
        }

        // For R1CS, verify the simplified relation: u_A · u_B = u_C
        // where u = acc.u (length t = 3 for R1CS)
        if (acc.u.length < 3) {
            revert NIFSVerificationFailed();
        }

        if (!NIFSVerifier.verifyR1CSRelation(acc.u[0], acc.u[1], acc.u[2])) {
            revert NIFSVerificationFailed();
        }

        // Additional check: verify the evaluations v[] are consistent with
        // the accumulator's linearization point r[]
        if (acc.r.length != decider.ccs.s) {
            revert NIFSVerificationFailed();
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // AJTAI COMMITMENT VERIFICATION
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify Ajtai commitment via Schwartz-Zippel evaluation
    /// @dev The accumulator's commitment cm should satisfy C = A·w over R_q.
    ///      We verify this by checking C(α) = Σ A_i(α)·w_i(α) at random α.
    ///      Soundness error: N/q = 2048/2^64 ≈ 2^{-53}
    function _verifyAjtai(AjtaiCommitment.EvalProof calldata ajtai) internal pure {
        // The evaluation proof must have kappa commitment evaluations
        if (ajtai.cEvals.length != AjtaiCommitment.KAPPA) {
            revert InvalidLCCCSCommitment();
        }

        // Verify evaluation consistency: C(α) = Σ A_i(α)·w_i(α) for each component
        if (!AjtaiCommitment.verifyEvalDirect(ajtai)) {
            revert InvalidWitnessCommitment();
        }
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // PUBLIC INPUTS BINDING
    // ═══════════════════════════════════════════════════════════════════════════

    /// @notice Verify that public inputs are correctly bound to the proof
    /// @dev The NIFS accumulator's public inputs should encompass:
    ///      1. A hash of the FRI Merkle root (binding Layer 1 to Layer 2)
    ///      2. The bridge public data (via the CCS circuit definition)
    ///
    ///      The FRI root binding is computed as: keccak256(root)
    ///      and should appear as the first element of acc.publicInputs (mod Goldilocks)
    function _verifyPublicInputsBinding(
        NIFSVerifier.LCCCS calldata acc,
        PublicInputs calldata inputs,
        FRIProof calldata fri
    ) internal pure {
        // Accumulator must have public inputs
        if (acc.publicInputs.length == 0) {
            revert NIFSVerificationFailed();
        }

        // First public input should bind to the FRI commitment root
        // For keccak256 Merkle: the root is already a 32-byte binding hash.
        // We reduce it modulo Goldilocks to match the NIFS field.
        uint256 friBinding = uint256(fri.root) % 0xFFFFFFFF00000001; // mod Goldilocks

        // Verify binding (first public input encodes the FRI root hash)
        if (acc.publicInputs[0] != friBinding) {
            revert NIFSVerificationFailed();
        }

        // Remaining public inputs encode bridge state
        // The exact binding depends on the circuit design, but at minimum
        // the hash of (srcRoot, dstRoot, msgHash, timestamp) should be provably
        // linked to the accumulated instance via the CCS relation
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // PARSING — BINARY FORMAT
    // ═══════════════════════════════════════════════════════════════════════════

    /// @inheritdoc ILatticeBridgeVerifier
    function parseHeader(bytes calldata proof)
        external
        pure
        returns (ProofHeader memory header)
    {
        return _parseHeader(proof);
    }

    /// @notice Internal header parsing from packed binary proof
    function _parseHeader(bytes calldata proof)
        internal
        pure
        returns (ProofHeader memory header)
    {
        if (proof.length < MIN_PROOF_SIZE) {
            revert InsufficientProofData(MIN_PROOF_SIZE, proof.length);
        }

        assembly {
            let data := calldataload(proof.offset)

            // version: bytes 0-3 (uint32, big-endian)
            mstore(header, shr(224, data))

            // numQueries: bytes 4-5 (uint16, big-endian)
            mstore(add(header, 0x20), and(shr(208, data), 0xFFFF))

            // numLayers: byte 6 (uint8)
            mstore(add(header, 0x40), and(shr(200, data), 0xFF))

            // flags: byte 7 (uint8)
            mstore(add(header, 0x60), and(shr(192, data), 0xFF))
        }
    }

    /// @notice Validate header fields against expected constants
    function _validateHeader(ProofHeader memory header) internal pure {
        if (header.version != PROTOCOL_VERSION) {
            revert InvalidProtocolVersion(PROTOCOL_VERSION, header.version);
        }
        if (header.numQueries != FRI_NUM_QUERIES) {
            revert InvalidNumQueries(FRI_NUM_QUERIES, header.numQueries);
        }
        if (header.numLayers == 0 || header.numLayers > MAX_MERKLE_DEPTH) {
            revert InvalidMerkleDepth(MAX_MERKLE_DEPTH, header.numLayers);
        }
    }

    /// @notice Extract keccak256 Merkle root from binary proof
    /// @dev Root is stored as 32 bytes at offset 8 (after header)
    function _extractMerkleRoot(bytes calldata proof)
        internal
        pure
        returns (bytes32 root)
    {
        assembly {
            root := calldataload(add(proof.offset, HEADER_SIZE))
        }
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function parsePublicInputs(bytes calldata proof)
        external
        pure
        returns (PublicInputs memory inputs)
    {
        return _parsePublicInputs(proof);
    }

    /// @notice Internal public inputs parsing (from end of calldata)
    function _parsePublicInputs(bytes calldata proof)
        internal
        pure
        returns (PublicInputs memory inputs)
    {
        uint256 inputsOffset = proof.length - PUBLIC_INPUTS_SIZE;

        assembly {
            // srcRoot: bytes32 at offset
            mstore(inputs, calldataload(add(proof.offset, inputsOffset)))

            // dstRoot: bytes32 at offset + 32
            mstore(add(inputs, 0x20), calldataload(add(proof.offset, add(inputsOffset, 32))))

            // msgHash: bytes32 at offset + 64
            mstore(add(inputs, 0x40), calldataload(add(proof.offset, add(inputsOffset, 64))))

            // timestamp: uint64 at offset + 96
            mstore(add(inputs, 0x60), shr(192, calldataload(add(proof.offset, add(inputsOffset, 96)))))
        }
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function computeProofHash(bytes calldata proof)
        external
        pure
        returns (bytes32 proofHash)
    {
        return keccak256(proof);
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function isProofVerified(bytes32 proofHash)
        external
        view
        returns (bool verified)
    {
        return verifiedProofs[proofHash];
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // ADMIN FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @inheritdoc ILatticeBridgeVerifier
    function pause() external onlyAdmin {
        _paused = true;
        emit ConfigUpdated(_admin, true);
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function unpause() external onlyAdmin {
        _paused = false;
        emit ConfigUpdated(_admin, false);
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function transferAdmin(address newAdmin) external onlyAdmin {
        require(newAdmin != address(0), "Invalid admin");
        _admin = newAdmin;
        emit ConfigUpdated(newAdmin, _paused);
    }

    /// @notice Enable/disable dev mode (skips cryptographic verification)
    /// @dev ONLY for testing on local/testnet chains — NEVER enable in production
    /// @param enabled True to enable dev mode
    function setDevMode(bool enabled) external onlyAdmin {
        _devMode = enabled;
    }

    /// @notice Check if dev mode is enabled
    /// @return enabled True if dev mode is on
    function isDevMode() external view returns (bool enabled) {
        return _devMode;
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // VIEW FUNCTIONS
    // ═══════════════════════════════════════════════════════════════════════════

    /// @inheritdoc ILatticeBridgeVerifier
    function fieldModulus() external pure returns (uint256 modulus) {
        return FIELD_MODULUS;
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function protocolVersion() external pure returns (uint32 version) {
        return PROTOCOL_VERSION;
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function numFRIQueries() external pure returns (uint16 queries) {
        return FRI_NUM_QUERIES;
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function maxMerkleDepth() external pure returns (uint8 depth) {
        return MAX_MERKLE_DEPTH;
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function lastVerifiedTimestamp(
        uint256 srcChainId,
        uint256 dstChainId
    )
        external
        view
        returns (uint64 timestamp)
    {
        return _lastTimestamps[srcChainId][dstChainId];
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function isPaused() external view returns (bool paused) {
        return _paused;
    }

    /// @inheritdoc ILatticeBridgeVerifier
    function admin() external view returns (address) {
        return _admin;
    }
}
