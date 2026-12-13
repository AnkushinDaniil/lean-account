// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";

import {DeployBunkerFrames} from "../../../script/DeployBunkerFrames.s.sol";
import {LeanBunkerAccount} from "../../../src/LeanBunkerAccount.sol";
import {LeanBunkerAccountFactory} from "../../../src/LeanBunkerAccountFactory.sol";
import {LeanBunkerFrameAccount} from "../../../src/frame/LeanBunkerFrameAccount.sol";
import {BunkerFrameCode} from "../../../src/frame/BunkerFrameCode.sol";

/// script/DeployBunkerFrames.s.sol, with the default EntryPoint and verifier, run in the test EVM against the
/// deterministic deployer (0x4e59...956C, with its published runtime code) and an EntryPoint v0.9 at its canonical address.
contract DeployBunkerFramesTest is Test {
    address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
    address constant SECP256K1_VERIFIER = address(0x81a1);
    bytes constant CREATE2_DEPLOYER_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

    DeployBunkerFrames script;

    function setUp() public {
        vm.etch(CREATE2_FACTORY, CREATE2_DEPLOYER_CODE);
        vm.etch(ENTRY_POINT_V09, address(new EntryPoint()).code);
        script = new DeployBunkerFrames();
    }

    function test_deploysTheImplementationAndTheFactoryAtTheirCreate2Addresses() public {
        (address account, address factory) = script.run();
        bytes memory accountInit = abi.encodePacked(
            type(LeanBunkerFrameAccount).creationCode, abi.encode(IEntryPoint(ENTRY_POINT_V09), SECP256K1_VERIFIER)
        );
        assertEq(account, vm.computeCreate2Address(0, keccak256(accountInit), CREATE2_FACTORY), "implementation");
        bytes memory factoryInit = abi.encodePacked(type(LeanBunkerAccountFactory).creationCode, abi.encode(account));
        assertEq(factory, vm.computeCreate2Address(0, keccak256(factoryInit), CREATE2_FACTORY), "factory");
        LeanBunkerFrameAccount a = LeanBunkerFrameAccount(payable(account));
        assertEq(address(a.entryPoint()), ENTRY_POINT_V09);
        assertEq(a.secp256k1Verifier(), SECP256K1_VERIFIER);
        assertEq(LeanBunkerAccountFactory(factory).ACCOUNT_IMPLEMENTATION(), account);
    }

    /// The helper is the one of the generated code: what the implementation deployed has its runtime, and its address
    /// follows from the implementation's (CREATE, nonce 1).
    function test_theImplementationDeploysItsHelper() public {
        (address account,) = script.run();
        address helper = LeanBunkerFrameAccount(payable(account)).frameHelper();
        assertEq(helper, vm.computeCreateAddress(account, 1));
        bytes memory creation = BunkerFrameCode.BUNKER_FRAME_HELPER;
        bytes memory runtime = new bytes(creation.length - 10);
        for (uint256 i = 0; i < runtime.length; i++) {
            runtime[i] = creation[10 + i];
        }
        assertEq(helper.code, runtime);
    }

    function test_aSecondRunIsIdempotent() public {
        (address account, address factory) = script.run();
        bytes32 accountHash = account.codehash;
        vm.expectCall(CREATE2_FACTORY, abi.encodePacked(bytes32(0)), 0);
        (address account2, address factory2) = script.run();
        assertEq(account2, account);
        assertEq(factory2, factory);
        assertEq(account.codehash, accountHash);
    }

    function test_aRunAfterTheImplementationAloneDeploysTheFactory() public {
        bytes memory accountInit = abi.encodePacked(
            type(LeanBunkerFrameAccount).creationCode, abi.encode(IEntryPoint(ENTRY_POINT_V09), SECP256K1_VERIFIER)
        );
        (bool ok,) = CREATE2_FACTORY.call(abi.encodePacked(bytes32(0), accountInit));
        assertTrue(ok);
        address account = vm.computeCreate2Address(0, keccak256(accountInit), CREATE2_FACTORY);
        (address account2, address factory) = script.run();
        assertEq(account2, account);
        assertEq(LeanBunkerAccountFactory(factory).ACCOUNT_IMPLEMENTATION(), account);
    }

    function test_theDeployedFactoryMakesAccountsThatHaveTheFunctionsOfBoth() public {
        (address account, address factory) = script.run();
        address[] memory keys = new address[](2);
        keys[0] = makeAddr("rotating");
        keys[1] = makeAddr("emergency");
        address predicted = LeanBunkerAccountFactory(factory).getAddress(keys, bytes32(0));
        assertEq(LeanBunkerAccountFactory(factory).createAccount(keys, bytes32(0)), predicted);
        LeanBunkerFrameAccount p = LeanBunkerFrameAccount(payable(predicted));
        assertEq(p.keys(keys[0]), 1);
        (uint256 e, uint256 s) = p.minimumRotationLimits();
        assertEq(e, 100_000);
        assertEq(s, 97_920);
        assertTrue(predicted != account);
    }

    function test_refusesAChainWithoutTheEntryPoint() public {
        vm.etch(ENTRY_POINT_V09, "");
        vm.expectRevert("no EntryPoint at this address");
        script.run();
    }

    /// The verifier is an immutable of the implementation, so another verifier is another implementation, at another
    /// address (the environment override is not tested here: the environment of the tests is shared).
    function test_theVerifierIsPartOfTheImplementationAddress() public {
        (address account,) = script.run();
        bytes memory other = abi.encodePacked(
            type(LeanBunkerFrameAccount).creationCode, abi.encode(IEntryPoint(ENTRY_POINT_V09), address(0x81b1))
        );
        assertTrue(vm.computeCreate2Address(0, keccak256(other), CREATE2_FACTORY) != account);
    }

    function test_theImplementationRefusesTheZeroVerifier() public {
        vm.expectRevert(LeanBunkerFrameAccount.InvalidVerifier.selector);
        new LeanBunkerFrameAccount(IEntryPoint(ENTRY_POINT_V09), address(0));
    }
}
