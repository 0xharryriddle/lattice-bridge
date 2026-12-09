// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

interface IReceiver {
    function handleMessage(
        uint32 sourceChainId,
        address sourceChainSender,
        uint64 nonce,
        bytes memory message
    ) external returns(bytes4);
}