// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import { Ownable } from "@openzeppelin/contracts/access/Ownable.sol";
import { Bridge } from "./Bridge.sol";
import { IWithdraw } from "../interfaces/IWithdraw.sol";
import { ITrustlessAMB } from "../amb/interfaces/ITrustlessAMB.sol";
import { IERC20 } from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import { ERC20Token } from "./Token.sol";
import { MintableERC20Token } from "./MintableToken.sol";

contract Withdraw is Bridge, IWithdraw {
    uint256 public immutable targetChainId;
    ITrustlessAMB public foreignAmb;

    uint256 internal constant GAS_LIMIT = 1_500_000;

    // Track wrapped tokens created on this chain
    mapping(address => address) public wrappedTokens;

    constructor(uint256 _targetChainId, ITrustlessAMB _foreignAmb) Ownable(msg.sender) {
        targetChainId = _targetChainId;
        foreignAmb = _foreignAmb;
    }

    function receiveSuccinct(address sourceAddress, bytes calldata data) external {
        require(msg.sender == address(foreignAmb), "Only AMB can call this function");

        (address recipient, uint256 amount, address sourceTokenAddress) = abi.decode(data, (address, uint256, address));

        // Get the corresponding token address on this chain
        address targetTokenAddress = tokenAddressConverters[targetChainId][sourceTokenAddress];

        address newTokenAddress;

        if (targetTokenAddress != address(0)) {
            // Token mapping exists, use existing token
            IERC20(targetTokenAddress).transfer(recipient, amount);
            newTokenAddress = targetTokenAddress;
        } else {
            // No mapping exists, create wrapped token or use existing wrapped token
            address wrappedToken = wrappedTokens[sourceTokenAddress];

            if (wrappedToken == address(0)) {
                // Create new wrapped token with mint capability
                string memory tokenName = string(abi.encodePacked("Wrapped ", _getTokenSymbol(sourceTokenAddress)));
                string memory tokenSymbol = string(abi.encodePacked("w", _getTokenSymbol(sourceTokenAddress)));

                wrappedToken = address(new MintableERC20Token(tokenName, tokenSymbol, address(this)));
                wrappedTokens[sourceTokenAddress] = wrappedToken;
            }

            // Mint wrapped tokens to recipient
            MintableERC20Token(wrappedToken).mint(recipient, amount);
            newTokenAddress = wrappedToken;
        }

        emit WithdrawEvent(sourceAddress, recipient, amount, sourceTokenAddress, newTokenAddress);
    }

    function _getTokenSymbol(address tokenAddress) internal pure returns (string memory) {
        // Simple conversion of address to string for token symbol
        return string(abi.encodePacked("TKN-", _toHexString(tokenAddress)));
    }

    function _toHexString(address addr) internal pure returns (string memory) {
        bytes memory buffer = new bytes(8);
        for (uint256 i = 0; i < 4; i++) {
            uint8 value = uint8(uint160(addr) >> (8 * (3 - i)));
            buffer[i * 2] = _toHexChar(value / 16);
            buffer[i * 2 + 1] = _toHexChar(value % 16);
        }
        return string(buffer);
    }

    function _toHexChar(uint8 value) internal pure returns (bytes1) {
        if (value < 10) {
            return bytes1(uint8(48 + value));
        } else {
            return bytes1(uint8(87 + value));
        }
    }
}
