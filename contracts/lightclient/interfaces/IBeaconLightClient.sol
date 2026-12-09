// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

interface IBeaconLightClient {
    function executionStateRoot(uint64 slot) external view returns (bytes32);
}
