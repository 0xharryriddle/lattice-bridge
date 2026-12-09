// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import {Script} from "forge-std/Script.sol";
import {console} from "forge-std/console.sol";
import {ERC20Token} from "../contracts/bridge/Token.sol";
import {MintableERC20Token} from "../contracts/bridge/MintableToken.sol";
import {TrustlessAMB} from "../contracts/amb/TrustlessAMB.sol";
import {Deposit} from "../contracts/bridge/Deposit.sol";
import {Withdraw} from "../contracts/bridge/Withdraw.sol";

/// @notice Deploy Bridge infrastructure on Chain A (source) and Chain B (destination).
/// Usage:
///   forge script scripts/DeployBridge.s.sol --rpc-url anvil_a --broadcast -vv
///   forge script scripts/DeployBridge.s.sol --rpc-url anvil_b --broadcast -vv
contract DeployBridge is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerPrivateKey);
        console.log("Deploying from:", deployer);
        console.log("Balance:", deployer.balance);

        // Two chain IDs
        uint256 chainAId = 31337; // default anvil
        uint256 chainBId = 31338;

        bool isChainA = block.chainid == 31337;
        bool isChainB = block.chainid == 31338;
        console.log("Chain ID:", block.chainid, isChainA ? "(Chain A)" : isChainB ? "(Chain B)" : "(unknown)");

        vm.startBroadcast(deployerPrivateKey);

        if (isChainA) {
            // ── Chain A: Deploy Token + Deposit ──────────────────────
            console.log("── Deploying Chain A (source) ──");

            // Deploy the source token
            ERC20Token srcToken = new ERC20Token("Bridge Token", "BRDG", deployer, 10000 ether);
            console.log("Source token:", address(srcToken));

            // Deploy a dummy light client (not used in this demo)
            // For real deployment, this would be a real beacon light client

            // Deploy AMB (paired with Chain A)
            TrustlessAMB ambA = new TrustlessAMB(address(0)); // lightClient = 0 for demo
            console.log("Chain A AMB:", address(ambA));

            // Deploy Deposit contract on Chain A
            Deposit deposit = new Deposit(chainAId, ITrustlessAMB(address(ambA)));
            console.log("Deposit contract:", address(deposit));

            // Configure Deposit: set Chain B's Withdraw address
            // Withdraw address on Chain B is: we'll deploy it after or pass as param
            address chainBWithdraw = vm.envOr("CHAIN_B_WITHDRAW", address(0));
            if (chainBWithdraw != address(0)) {
                deposit.setWithdrawAddress(uint32(chainBId), chainBWithdraw);
                console.log("Withdraw address set:", chainBWithdraw);
            }

            // Map token: Chain A token → Chain B token (will be deployed on Chain B)
            address chainBWrappedToken = vm.envOr("CHAIN_B_TOKEN", address(0));
            if (chainBWrappedToken != address(0)) {
                deposit.setMapping(chainBId, address(srcToken), chainBWrappedToken);
                console.log("Token mapped to:", chainBWrappedToken);
            }

            console.log("Chain A deployment complete");
            console.log("  Token:", address(srcToken));
            console.log("  Deposit:", address(deposit));
            console.log("  AMB:", address(ambA));

        } else if (isChainB) {
            // ── Chain B: Deploy Wrapped Token + Withdraw ─────────────
            console.log("── Deploying Chain B (destination) ──");

            // Deploy the wrapped/mintable token
            MintableERC20Token wToken = new MintableERC20Token("Wrapped Bridge Token", "wBRDG", deployer);
            console.log("Wrapped token:", address(wToken));

            // Deploy AMB (paired with Chain B)
            TrustlessAMB ambB = new TrustlessAMB(address(0)); // lightClient = 0 for demo
            console.log("Chain B AMB:", address(ambB));

            // Deploy Withdraw contract on Chain B
            Withdraw withdraw = new Withdraw(chainBId, ITrustlessAMB(address(ambB)));
            console.log("Withdraw contract:", address(withdraw));

            // Configure Withdraw: set Deposit address mapping
            address chainADeposit = vm.envOr("CHAIN_A_DEPOSIT", address(0));
            if (chainADeposit != address(0)) {
                // Map Chain A token to Chain B wrapped token
                address chainAToken = vm.envOr("CHAIN_A_TOKEN", address(0));
                if (chainAToken != address(0)) {
                    withdraw.setMapping(chainAId, chainAToken, address(wToken));
                    console.log("Token mapping: Chain A", chainAToken, "→ Chain B", address(wToken));
                }
            }

            console.log("Chain B deployment complete");
            console.log("  Wrapped token:", address(wToken));
            console.log("  Withdraw:", address(withdraw));
            console.log("  AMB:", address(ambB));
        }

        vm.stopBroadcast();
    }
}
