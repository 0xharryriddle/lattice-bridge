// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import {Script} from "forge-std/Script.sol";
import {console} from "forge-std/console.sol";

/// @notice Minimal cross-chain bridge demo contracts for local Anvil demo.
contract DemoToken {
    string  public name;
    string  public symbol;
    uint8   public decimals = 18;
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 amount);

    constructor(string memory _name, string memory _symbol) {
        name = _name; symbol = _symbol;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function burn(address from, uint256 amount) external {
        require(balanceOf[from] >= amount, "insufficient balance");
        balanceOf[from] -= amount;
        emit Transfer(from, address(0), amount);
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "insufficient");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function approve(address, uint256) external pure returns (bool) { return true; }
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(balanceOf[from] >= amount, "insufficient");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }
}

/// @notice BridgeDeposit on source chain
contract BridgeDeposit {
    event Deposited(address indexed user, uint256 amount, address token, uint256 targetChain);

    DemoToken public token;
    uint256   public targetChainId;

    constructor(DemoToken _token, uint256 _targetChainId) {
        token = _token; targetChainId = _targetChainId;
    }

    function deposit(uint256 amount) external {
        require(token.balanceOf(msg.sender) >= amount, "insufficient");
        token.burn(msg.sender, amount);
        emit Deposited(msg.sender, amount, address(token), targetChainId);
    }
}

/// @notice BridgeWithdraw on destination chain
contract BridgeWithdraw {
    event Withdrawn(address indexed user, uint256 amount, address token);

    DemoToken public wrappedToken;

    constructor(DemoToken _wrappedToken) {
        wrappedToken = _wrappedToken;
    }

    /// Called by relayer after observing a deposit on source chain
    function withdraw(address user, uint256 amount) external {
        wrappedToken.mint(user, amount);
        emit Withdrawn(user, amount, address(wrappedToken));
    }
}

/// @notice DeployBridgeDemo — deploys everything for the 2-chain demo
contract DeployBridgeDemo is Script {
    function run() external {
        address deployer = msg.sender;

        bool isChainA = block.chainid == 31337;
        bool isChainB = block.chainid == 31338;
        console.log("Chain ID:", block.chainid);

        vm.startBroadcast();

        if (isChainA) {
            // Source chain
            DemoToken token = new DemoToken("LatticeToken", "LAT");
            token.mint(deployer, 1_000_000 ether);
            BridgeDeposit deposit = new BridgeDeposit(token, 31338);
            console.log("CHAIN_A_TOKEN=", address(token));
            console.log("CHAIN_A_DEPOSIT=", address(deposit));
            console.log("Deployer LAT balance:", token.balanceOf(deployer) / 1e18, "LAT");
        } else if (isChainB) {
            // Destination chain
            DemoToken wToken = new DemoToken("Wrapped Lattice", "wLAT");
            BridgeWithdraw withdraw = new BridgeWithdraw(wToken);
            console.log("CHAIN_B_TOKEN=", address(wToken));
            console.log("CHAIN_B_WITHDRAW=", address(withdraw));
        }

        vm.stopBroadcast();
    }
}
