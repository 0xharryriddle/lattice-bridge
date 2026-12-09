// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { ITrustlessAMB } from "./interfaces/ITrustlessAMB.sol";
import { IBeaconLightClient } from "../lightclient/interfaces/IBeaconLightClient.sol";

abstract contract TrustlessAMBStorage is ITrustlessAMB {
    mapping(uint256 => bytes32) public messages;

    mapping(bytes32 => ExecutiontStatus) public executionStatus;

    IBeaconLightClient public lightClient;

    // The address of the AMB contract on the other chain
    // TODO: arrays
    address public otherSideAMB;

    uint256 public chainId;
    uint256 public nonce;
    uint256 public maxGasPerTx;

    address public messageSender;
    bytes32 public messageId;
}
