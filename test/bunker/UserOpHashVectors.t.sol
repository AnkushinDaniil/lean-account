// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

/// @notice Confirms an independent `getUserOpHash` implementation (the Bunker Mode reference wallet code) against the REAL
///         EntryPoint v0.9.0 on static vectors (test/fixtures/bunker/userop-hash.json), at the canonical EntryPoint address.
contract UserOpHashVectors is Test {
    address internal constant CANONICAL = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
    EntryPoint internal ep;

    function setUp() public {
        EntryPoint tmp = new EntryPoint();
        vm.etch(CANONICAL, address(tmp).code); // OZ EIP712 rebuilds its domain separator when address(this) differs
        ep = EntryPoint(payable(CANONICAL));
    }

    function _k(uint256 i, string memory f) private pure returns (string memory) {
        return string.concat(".cases[", vm.toString(i), "].", f);
    }

    function test_userOpHashVectorsMatchRealEntryPoint() public {
        string memory json = vm.readFile("test/fixtures/bunker/userop-hash.json");
        assertEq(vm.parseJsonAddress(json, ".entryPoint"), CANONICAL);
        uint256 n;
        while (vm.keyExistsJson(json, _k(n, "name"))) {
            string memory name = vm.parseJsonString(json, _k(n, "name"));
            vm.chainId(vm.parseJsonUint(json, _k(n, "chainId")));
            PackedUserOperation memory op;
            op.sender = vm.parseJsonAddress(json, _k(n, "userOp.sender"));
            op.nonce = vm.parseUint(vm.parseJsonString(json, _k(n, "userOp.nonce")));
            op.initCode = vm.parseJsonBytes(json, _k(n, "userOp.initCode"));
            op.callData = vm.parseJsonBytes(json, _k(n, "userOp.callData"));
            op.accountGasLimits = vm.parseJsonBytes32(json, _k(n, "userOp.accountGasLimits"));
            op.preVerificationGas = vm.parseUint(vm.parseJsonString(json, _k(n, "userOp.preVerificationGas")));
            op.gasFees = vm.parseJsonBytes32(json, _k(n, "userOp.gasFees"));
            op.paymasterAndData = vm.parseJsonBytes(json, _k(n, "userOp.paymasterAndData"));
            address delegate = vm.parseJsonAddress(json, _k(n, "eip7702Delegate"));
            if (delegate != address(0)) vm.etch(op.sender, abi.encodePacked(hex"ef0100", delegate));
            else vm.etch(op.sender, "");
            bytes32 expected = vm.parseJsonBytes32(json, _k(n, "userOpHash"));
            assertEq(ep.getUserOpHash(op), expected, name);
            n++;
        }
        assertGe(n, 11, "vector file shrank");
    }
}
