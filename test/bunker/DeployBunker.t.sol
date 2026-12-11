// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";

import {DeployBunker} from "../../script/DeployBunker.s.sol";
import {LeanBunkerAccount} from "../../src/LeanBunkerAccount.sol";
import {LeanBunkerAccountFactory} from "../../src/LeanBunkerAccountFactory.sol";

/// script/DeployBunker.s.sol, with the default EntryPoint (the ENTRY_POINT override is not tested here: the environment
/// of the tests is shared), run in the test EVM against the deterministic deployer (0x4e59...956C, with its
/// published runtime code) and an EntryPoint v0.9 at its canonical address.
contract DeployBunkerTest is Test {
    address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
    /// The runtime code of the deterministic deployment proxy (Arachnid's), which a forge test EVM does not have.
    bytes constant CREATE2_DEPLOYER_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

    DeployBunker script;

    function setUp() public {
        vm.etch(CREATE2_FACTORY, CREATE2_DEPLOYER_CODE);
        vm.etch(ENTRY_POINT_V09, address(new EntryPoint()).code);
        script = new DeployBunker();
    }

    function test_deploysTheImplementationAndTheFactoryAtTheirCreate2Addresses() public {
        (address account, address factory) = script.run();

        bytes memory accountInit =
            abi.encodePacked(type(LeanBunkerAccount).creationCode, abi.encode(IEntryPoint(ENTRY_POINT_V09)));
        assertEq(
            account, vm.computeCreate2Address(0, keccak256(accountInit), CREATE2_FACTORY), "implementation address"
        );
        bytes memory factoryInit = abi.encodePacked(type(LeanBunkerAccountFactory).creationCode, abi.encode(account));
        assertEq(factory, vm.computeCreate2Address(0, keccak256(factoryInit), CREATE2_FACTORY), "factory address");

        assertGt(account.code.length, 0);
        assertGt(factory.code.length, 0);
        assertEq(address(LeanBunkerAccount(payable(account)).entryPoint()), ENTRY_POINT_V09, "the EntryPoint");
        assertEq(LeanBunkerAccountFactory(factory).ACCOUNT_IMPLEMENTATION(), account, "the factory's implementation");
    }

    /// A second run deploys nothing: no call to the deterministic deployer, the same addresses.
    function test_aSecondRunIsIdempotent() public {
        (address account, address factory) = script.run();
        bytes32 accountHash = account.codehash;
        bytes32 factoryHash = factory.codehash;

        vm.expectCall(CREATE2_FACTORY, abi.encodePacked(bytes32(0)), 0);
        (address account2, address factory2) = script.run();

        assertEq(account2, account);
        assertEq(factory2, factory);
        assertEq(account.codehash, accountHash);
        assertEq(factory.codehash, factoryHash);
    }

    /// A run that was interrupted after the implementation resumes with the factory alone.
    function test_aRunAfterTheImplementationAloneDeploysTheFactory() public {
        bytes memory accountInit =
            abi.encodePacked(type(LeanBunkerAccount).creationCode, abi.encode(IEntryPoint(ENTRY_POINT_V09)));
        (bool ok,) = CREATE2_FACTORY.call(abi.encodePacked(bytes32(0), accountInit));
        assertTrue(ok);
        address account = vm.computeCreate2Address(0, keccak256(accountInit), CREATE2_FACTORY);
        assertGt(account.code.length, 0);

        (address account2, address factory) = script.run();
        assertEq(account2, account);
        assertGt(factory.code.length, 0);
        assertEq(LeanBunkerAccountFactory(factory).ACCOUNT_IMPLEMENTATION(), account);
    }

    /// The factory of the script makes working accounts (the counterfactual address is the account's).
    function test_theDeployedFactoryMakesAccounts() public {
        (address account, address factory) = script.run();
        address[] memory keys = new address[](2);
        keys[0] = makeAddr("rotating");
        keys[1] = makeAddr("emergency");
        address predicted = LeanBunkerAccountFactory(factory).getAddress(keys, bytes32(0));
        assertEq(LeanBunkerAccountFactory(factory).createAccount(keys, bytes32(0)), predicted);
        assertEq(LeanBunkerAccount(payable(predicted)).keys(keys[0]), 1);
        assertEq(LeanBunkerAccount(payable(predicted)).keys(keys[1]), 1);
        assertEq(address(LeanBunkerAccount(payable(predicted)).entryPoint()), ENTRY_POINT_V09);
        assertTrue(predicted != account);
    }

    function test_refusesAChainWithoutTheEntryPoint() public {
        vm.etch(ENTRY_POINT_V09, "");
        vm.expectRevert("no EntryPoint at this address");
        script.run();
    }
}
