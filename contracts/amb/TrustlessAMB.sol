// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { ITrustlessAMB } from "./interfaces/ITrustlessAMB.sol";
import { TrustlessAMBStorage } from "./TrustlessAMBStorage.sol";
import { RLPReader } from "../libraries/rlp/RLPReader.sol";
import { StorageProofLib } from "./libraries/StorageProofLib.sol";
import { IBeaconLightClient } from "../lightclient/interfaces/IBeaconLightClient.sol";

contract TrustlessAMB is TrustlessAMBStorage {
    using RLPReader for RLPReader.RLPItem;
    using RLPReader for bytes;

    bytes32 internal constant EMPTY_MESSAGE_ID =
        bytes32(0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff);
    address internal constant EMPTY_ADDRESS = address(0xFFfFfFffFFfffFFfFFfFFFFFffFFFffffFfFFFfF);

    constructor(address _lightClient, uint256 newMaxGasPerTx, address _otherSideAMB) {
        lightClient = IBeaconLightClient(_lightClient);
        maxGasPerTx = newMaxGasPerTx;
        otherSideAMB = _otherSideAMB;

        chainId = block.chainid;
        messageSender = EMPTY_ADDRESS;
        messageId = EMPTY_MESSAGE_ID;
    }

    function send(
        address receiver,
        uint256 chainId,
        uint256 gasLimit,
        bytes calldata data
    )
        external
        returns (bytes32)
    {
        require(gasLimit <= maxGasPerTx, "TrustlessAMB: Gas limit exceeds max");

        bytes memory message = abi.encode(
            Vars({
                nonce: nonce,
                sender: msg.sender,
                receiver: receiver,
                chainId: chainId,
                gasLimit: gasLimit,
                data: data
            })
        );

        bytes32 messageRoot = keccak256(message);
        messages[nonce] = messageRoot;

        emit SentMessage(nonce, messageRoot, message);

        unchecked {
            nonce++;
        }

        return messageRoot;
    }

    function executeMessage(
        uint64 slot,
        bytes calldata message,
        bytes[] calldata accountProof,
        bytes[] calldata storageProof
    )
        external
        returns (bool)
    {
        bytes32 messageRoot = keccak256(message);
        Vars memory vars = abi.decode(message, (Vars));

        require(executionStatus[messageRoot] == ExecutiontStatus.NOT_EXECUTED, "TrustlessAMB: Message already executed");
        require(vars.chainId == chainId, "TrustlessAMB: Wrong chainId");

        {
            bytes32 executionStateRoot = lightClient.executionStateRoot(slot);
            require(executionStateRoot != bytes32(0), "TrustlessAMB: Execution State Root not found");

            bytes32 storageRoot = StorageProofLib.getStorageRoot(accountProof, otherSideAMB, executionStateRoot);

            bytes32 slotKey = keccak256(abi.encode(keccak256(abi.encode(vars.nonce, 0))));
            uint256 slotValue = StorageProofLib.getStorageValue(slotKey, storageRoot, storageProof);
            require(bytes32(slotValue) == messageRoot, "TrustlessAMB: Invalid message proof (hash)");
        }

        bool status;
        {
            require(messageId == EMPTY_MESSAGE_ID, "TrustlessAMB: Different message execution in execution");
            messageId = messageRoot;
            messageSender = vars.sender;

            // ensure enough gas for the call + 3 SSTORE + event
            require((gasleft() * 63) / 64 > vars.gasLimit + 40_000, "TrustlessAMB: Insufficient gas");
            bytes memory recieveCall =
                abi.encodeWithSignature("receiveSuccinct(address,bytes)", messageSender, vars.data);
            (status,) = vars.receiver.call{ gas: vars.gasLimit }(recieveCall);
            messageId = EMPTY_MESSAGE_ID;
            messageSender = EMPTY_ADDRESS;
        }

        {
            executionStatus[messageRoot] =
                status ? ExecutiontStatus.EXECUTED_SUCCEEDED : ExecutiontStatus.EXECUTED_FAILED;
            emit ExecutedMessage(vars.nonce, messageRoot, message, status);
        }

        return status;
    }
}
