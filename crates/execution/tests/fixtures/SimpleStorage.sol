// SPDX-License-Identifier: MIT
//
// Test fixture for artex-execution: one storage slot, an event, a revert,
// and a view of the block environment the EVM sees.

pragma solidity ^0.8.20;

contract SimpleStorage {
    uint256 public value;

    event ValueSet(address indexed by, uint256 value);

    function set(uint256 newValue) external {
        value = newValue;
        emit ValueSet(msg.sender, newValue);
    }

    function fail() external pure {
        revert("SimpleStorage: failed");
    }

    function blockInfo()
        external
        view
        returns (
            uint256 number,
            uint256 timestamp,
            address coinbase,
            uint256 basefee,
            uint256 chainid,
            uint256 gaslimit,
            uint256 prevrandao,
            bytes32 parentHash
        )
    {
        number = block.number;
        timestamp = block.timestamp;
        coinbase = block.coinbase;
        basefee = block.basefee;
        chainid = block.chainid;
        gaslimit = block.gaslimit;
        prevrandao = block.prevrandao;
        parentHash = blockhash(block.number - 1);
    }
}
