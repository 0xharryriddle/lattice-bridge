// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

interface ISigVerifier {
    function verify(
        bytes memory h, //a 32 bytes hash
        bytes memory salt, // compacted signature salt part
        uint256[] memory s2, // compacted signature s2 part
        uint256[] memory ntth // public key, compacted representing coefficients over 16 bits
    )
        external
        view
        returns (bool result);

    function GetPublicKey(address _from) external view returns (uint256[] memory Kpub);
}
