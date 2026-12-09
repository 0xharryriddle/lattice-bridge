// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { IBeaconLightClient } from "../../lightclient/interfaces/IBeaconLightClient.sol";

interface ITrustlessAMB {
    enum ExecutiontStatus {
        NOT_EXECUTED,
        INVALID,
        EXECUTED_FAILED,
        EXECUTED_SUCCEEDED
    }

    struct Vars {
        uint256 nonce;
        address sender;
        address receiver;
        uint256 chainId;
        uint256 gasLimit;
        bytes data;
    }

    event SentMessage(uint256 indexed nonce, bytes32 indexed msgHash, bytes message);

    event ExecutedMessage(uint256 indexed nonce, bytes32 indexed msgHash, bytes message, bool status);

    function lightClient() external view returns (IBeaconLightClient);

    function send(
        address receiver,
        uint256 chainId,
        uint256 gasLimit,
        bytes calldata data
    )
        external
        returns (bytes32);

    function executeMessage(
        uint64 slot,
        bytes calldata message,
        bytes[] calldata accountProof,
        bytes[] calldata storageProof
    )
        external
        returns (bool);
}
