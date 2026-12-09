// SPDX-License-Identifier: MIT
pragma solidity 0.8.22;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {TrustlessAMB} from "../../contracts/amb/TrustlessAMB.sol";
import {ITrustlessAMB} from "../../contracts/amb/interfaces/ITrustlessAMB.sol";
import {StorageProofLib} from "../../contracts/amb/libraries/StorageProofLib.sol";
import {IBeaconLightClient} from "../../contracts/lightclient/interfaces/IBeaconLightClient.sol";
import {RLPWriter} from "../../contracts/libraries/rlp/RLPWriter.sol";

contract TrustlessAMBRoundTripTest is Test, IBeaconLightClient {
    address private constant SENDER = address(0xA11CE);
    uint256 private constant GAS_LIMIT = 200_000;

    // The test supplies a synthetic trusted root, not a beacon finality proof.
    mapping(uint64 => bytes32) public override executionStateRoot;
    bytes32 private delivery;

    function receiveSuccinct(address sender, bytes calldata data) external {
        delivery = keccak256(abi.encode(msg.sender, sender, data));
    }

    function test_sendExecute_preservesEmittedVars() public {
        TrustlessAMB source = new TrustlessAMB(address(this), GAS_LIMIT, address(0));
        _roundTrip(
            source, 0, (uint256(1) << 48) + 9,
            hex"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fff00"
        );
        _roundTrip(source, 1, 10, "");
        // Foundry limits block.chainid to uint64. The wire itself has no such restriction.
        _send(source, 2, (uint256(1) << 200) + 9, hex"c0de");
    }

    function _roundTrip(TrustlessAMB source, uint256 nonce, uint256 destinationChain, bytes memory data) private {
        vm.chainId(source.chainId());
        bytes memory message = _send(source, nonce, destinationChain, data);

        // Commit the actual source mapping word into a one-leaf storage trie, not a full chain snapshot.
        bytes32 position = keccak256(abi.encode(nonce, uint256(0)));
        bytes32 stored = vm.load(address(source), position);
        bytes[] memory storageProof = _leaf(keccak256(abi.encode(position)), RLPWriter.writeUint(uint256(stored)));
        bytes[] memory accountProof = _accountProof(address(source), keccak256(storageProof[0]));
        uint64 slot = uint64(nonce + 1);
        executionStateRoot[slot] = keccak256(accountProof[0]);

        vm.chainId(destinationChain);
        TrustlessAMB destination = new TrustlessAMB(address(this), GAS_LIMIT, address(source));
        assertTrue(destination.executeMessage(slot, message, accountProof, storageProof));
        assertEq(delivery, keccak256(abi.encode(address(destination), SENDER, data)));
        assertEq(
            uint256(destination.executionStatus(keccak256(message))),
            uint256(ITrustlessAMB.ExecutiontStatus.EXECUTED_SUCCEEDED)
        );
    }

    function _send(TrustlessAMB source, uint256 nonce, uint256 destinationChain, bytes memory data)
        private returns (bytes memory message)
    {
        vm.recordLogs();
        vm.prank(SENDER);
        bytes32 id = source.send(address(this), destinationChain, GAS_LIMIT, data);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        Vm.Log memory sent = logs[logs.length - 1];
        assertEq(sent.emitter, address(source));
        assertEq(sent.topics[0], keccak256("SentMessage(uint256,bytes32,bytes)"));
        assertEq(sent.topics[1], bytes32(nonce));
        assertEq(sent.topics[2], id);
        message = abi.decode(sent.data, (bytes));
        assertEq(id, keccak256(message));

        // One dynamic tuple: its outer offset precedes the ordinary six-field tuple body.
        assertEq(message, bytes.concat(bytes32(uint256(32)), abi.encode(nonce, SENDER, address(this), destinationChain, GAS_LIMIT, data)));
    }

    function _accountProof(address source, bytes32 storageRoot) private view returns (bytes[] memory) {
        bytes[] memory fields = new bytes[](4);
        fields[0] = RLPWriter.writeUint(1);
        fields[1] = RLPWriter.writeUint(source.balance);
        fields[2] = RLPWriter.writeBytes(abi.encodePacked(storageRoot));
        fields[3] = RLPWriter.writeBytes(abi.encodePacked(source.codehash));
        return _leaf(keccak256(abi.encodePacked(source)), RLPWriter.writeList(fields));
    }

    function _leaf(bytes32 key, bytes memory value) private pure returns (bytes[] memory proof) {
        bytes[] memory fields = new bytes[](2);
        fields[0] = RLPWriter.writeBytes(bytes.concat(hex"20", key)); // even-length terminal path
        fields[1] = RLPWriter.writeBytes(value);
        proof = new bytes[](1);
        proof[0] = RLPWriter.writeList(fields);
    }

    function test_storageProofDecodesShortBigEndianWord() public pure {
        bytes32 key = keccak256("short storage word");
        bytes[] memory proof = _leaf(key, hex"820123"); // RLP of the two-byte integer 0x0123
        assertEq(StorageProofLib.getStorageValue(key, keccak256(proof[0]), proof), 0x0123);
    }
}
