// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IUpdater {
    event HeaderAccepted(uint256 indexed number, bytes32 indexed hash);

    /// Called by any block header relayer to submit a new header along with a zk-proof.
    function headerUpdate(bytes calldata header, bytes calldata proof, bytes calldata pubInputs) external;

    function isKnown(bytes32 hash) external view returns (bool);

    function getHeader(uint256 number) external view returns (bytes memory);
}