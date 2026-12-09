// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

interface IDeposit {
    event DepositEvent(address indexed sender, address indexed recipient, uint256 amount, address tokenAddress);

    function deposit(uint32 chainId, address recipient, uint256 amount, address tokenAddress) external;
}
