// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { Ownable } from "@openzeppelin/contracts/access/Ownable.sol";
import { Bridge } from "./Bridge.sol";
import { IDeposit } from "../interfaces/IDeposit.sol";
import { ITrustlessAMB } from "../amb/interfaces/ITrustlessAMB.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract Deposit is Bridge, IDeposit {
    uint256 internal constant GAS_LIMIT = 1_500_000;

    uint256 public immutable sourceChainId;

    ITrustlessAMB public homeAmb;
    mapping(uint256 => address) public withdrawAddresses;

    constructor(uint256 _sourceChainId, ITrustlessAMB _homeAmb) Ownable(msg.sender) {
        sourceChainId = _sourceChainId;
        homeAmb = _homeAmb;
    }

    function deposit(uint32 chainId, address recipient, uint256 amount, address tokenAddress) external {
        require(withdrawAddresses[chainId] != address(0), "Withdraw address not set for target chain");
        require(tokenAddressConverters[chainId][tokenAddress] != address(0), "Invalid token address");
        require(amount > 0 && amount <= 100 ether, "Can deposit between 0 and 100 tokens at a time");
        require(IERC20(tokenAddress).balanceOf(msg.sender) >= amount, "Insufficient balance");

        IERC20(tokenAddress).transferFrom(msg.sender, address(this), amount);

        bytes memory msgData = abi.encode(recipient, amount, tokenAddress);
        homeAmb.send(withdrawAddresses[chainId], chainId, GAS_LIMIT, msgData);

        emit DepositEvent(msg.sender, recipient, amount, tokenAddress);
    }

    function setWithdrawAddress(uint32 _chainId, address _withdrawAddress) external onlyOwner {
        withdrawAddresses[_chainId] = _withdrawAddress;
    }
}
