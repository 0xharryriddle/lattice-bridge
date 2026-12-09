// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

library MessagingLib {
    enum MessageStatus {
        NOT_EXECUTED,
        FAILED,
        SUCCEEDED
    }

    struct Message {
        uint8 version;
        uint256 nonce;
        uint32 sourceChainId;
        uint32 targetChainId;
        address sourceChainSender;
        address targetChainRecipient;
        bytes32 data;
    }
}
