// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { RLPReader } from "../../libraries/rlp/RLPReader.sol";
import { MerkleTrie } from "../../libraries/trie/MerkleTrie.sol";

library StorageProofLib {
    using RLPReader for RLPReader.RLPItem;
    using RLPReader for bytes;

    function getStorageValue(
        bytes32 slotHash,
        bytes32 storageRoot,
        bytes[] memory _stateProof
    )
        internal
        pure
        returns (uint256)
    {
        bytes memory value = MerkleTrie.get(abi.encodePacked(slotHash), _stateProof, storageRoot).readBytes();
        require(value.length <= 32 && (value.length == 0 || value[0] != 0), "Invalid storage integer");
        // bytes32 pads on the right; a storage integer is minimal big-endian.
        return uint256(bytes32(value)) >> (8 * (32 - value.length));
    }

    function getStorageRoot(
        bytes[] memory proof,
        address contractAddress,
        bytes32 stateRoot
    )
        internal
        pure
        returns (bytes32)
    {
        bytes32 addressHash = keccak256(abi.encodePacked(contractAddress));
        RLPReader.RLPItem[] memory acctFields = MerkleTrie.get(abi.encodePacked(addressHash), proof, stateRoot).readList();
        require(acctFields.length == 4);
        bytes memory root = acctFields[2].readBytes();
        require(root.length == 32, "Invalid storage root length");
        return bytes32(root);
    }
}
