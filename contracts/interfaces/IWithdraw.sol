// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

interface IWithdraw {
    event WithdrawEvent(
        address indexed sender, address indexed recipient, uint256 amount, address tokenAddress, address newTokenAddress
    );

    function receiveSuccinct(address sourceAddress, bytes calldata data) external;
}
