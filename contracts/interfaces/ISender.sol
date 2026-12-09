// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

interface ISender {
    function send(
        uint32 targetChainId,
        address targetChainRecipient,
        bytes calldata message
    ) external returns(bytes32);
}