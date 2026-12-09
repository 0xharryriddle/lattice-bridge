// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { Ownable } from "@openzeppelin/contracts/access/Ownable.sol";

abstract contract Bridge is Ownable {
    mapping(uint256 => mapping(address => address)) public tokenAddressConverters;

    function setMapping(uint256 chainId, address addr1, address addr2) external onlyOwner {
        tokenAddressConverters[chainId][addr1] = addr2;
    }

    function tokenIsExisted(uint256 chainId, address addr) public view returns (bool) {
        return tokenAddressConverters[chainId][addr] != address(0);
    }
}
