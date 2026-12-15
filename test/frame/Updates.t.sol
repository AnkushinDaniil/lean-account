// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore} from "../../src/IPortableAccountCore.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {LeanAccountHarness} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

contract FrameUpdatesTest is FrameSetup {
    function test_proxyCountsStandaloneAndBatchedFrameUpdates() public {
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer[] memory initial = new IPortableAccountCore.Signer[](1);
        initial[0] = _signer(ecdsaVerifier, aliceBytes);
        IPortableAccountCore.Signer[] memory next = new IPortableAccountCore.Signer[](1);
        next[0] = _signer(ecdsaVerifier, abi.encodePacked(bob));
        LeanAccount account = _createAs(initial, address(frameCode));
        address proxy = address(account);
        bytes32 hash = _begin(proxy);
        _proveEcdsa(aliceKey, 0, hash);
        _proveEcdsa(bobKey, 0, hash);
        _verify(proxy, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(proxy, 0, abi.encodeCall(account.setSigners, (next))));
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, next);

        hash = _begin(proxy);
        _proveEcdsa(bobKey, 0, hash);
        _proveEcdsa(aliceKey, 0, hash);
        _verify(proxy, APPROVE_EXECUTION_AND_PAYMENT);
        bytes memory action = abi.encodeCall(account.setSignersAndMigrate, (initial, address(implementation), ""));
        vm.expectRevert(IPortableAccountCore.NotSelf.selector);
        account.setSignersAndMigrate(initial, address(implementation), "");
        assertTrue(_senderFrame(proxy, 0, action));
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 3);
        _assertSigners(account, initial);
    }

    function test_framesOnlyDelegateRequiresBothPoliciesAndRollsBackOnFailedDelegation() public {
        LeanAccountHarness source = new LeanAccountHarness(new IPortableAccountCore.Signer[](0), frameHelper, model);
        _delegate(address(source));
        LeanAccount account = LeanAccount(payable(alice));
        LeanSphincsSigner.Key memory original = _key("original");
        IPortableAccountCore.Signer[] memory initial = _hybridSigners(alice, original);
        _proved(true, original);
        vm.prank(alice);
        account.initialize(initial);
        assertEq(account.updateNonce(), 0);

        LeanSphincsSigner.Key memory replacement = _key("replacement");
        IPortableAccountCore.Signer[] memory next = factory.leanSphincsSigners(replacement.pkSeed, replacement.pkRoot);
        bytes memory action = abi.encodeCall(account.setSignersAndMigrate, (next, address(frameCode), ""));
        // A legacy EOA can self-call with its ECDSA key. It still needs the original PQ key.
        _proved(true, replacement);
        vm.prank(alice, alice);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(_publicKey(original))));
        account.setSignersAndMigrate(next, address(frameCode), "");

        _proved(true, original);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(alice, 0, action), "no replacement claim");
        assertEq(account.updateNonce(), 0);
        _assertSigners(account, initial);

        bytes32 hash = _proved(true, original);
        _proveLeanSphincs(replacement, 0, hash);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        model.setRefuseDelegation(true);
        assertFalse(_senderFrame(alice, 0, action));
        assertEq(account.updateNonce(), 0);
        assertEq(model.pendingDelegate(alice), address(0));
        _assertSigners(account, initial);

        model.setRefuseDelegation(false);
        hash = _proved(true, original);
        _proveLeanSphincs(replacement, 0, hash);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(alice, 0, action));
        assertEq(model.pendingDelegate(alice), address(frameCode));
        assertEq(account.updateNonce(), 2);
        _assertSigners(account, next);
    }

    function test_4337DelegateAcceptsOnlyTheEntryPointAndChecksTheIncomingProof() public {
        _delegate(address(frameCode));
        LeanAccountWith4337 account = LeanAccountWith4337(payable(alice));
        vm.deal(alice, 1 ether);
        LeanSphincsSigner.Key memory original = _key("original");
        IPortableAccountCore.Signer[] memory initial = _hybridSigners(alice, original);
        vm.prank(alice, alice);
        account.initialize4337(initial);

        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        IPortableAccountCore.Signer[] memory next = new IPortableAccountCore.Signer[](1);
        next[0] = _signer(ecdsaVerifier, abi.encodePacked(bob));
        bytes[] memory proofs = new bytes[](1);
        bytes32 digest = account.setSignersHash(next);
        proofs[0] = _ecdsa(aliceKey, digest);
        vm.prank(address(entryPoint));
        vm.expectRevert(LeanAccountWith4337.InvalidProof.selector);
        account.setSignersAndMigrate4337(next, proofs, address(implementation), "");

        proofs[0] = _ecdsa(bobKey, digest);
        vm.prank(alice, alice);
        vm.expectPartialRevert(BaseAccount.NotFromEntryPoint.selector);
        account.setSignersAndMigrate4337(next, proofs, address(implementation), "");
        assertEq(account.updateNonce(), 0);
        _assertSigners(account, initial);

        // Begin a modeled transaction for SETSELFDELEGATE. Authorization comes entirely from the UserOp.
        _begin(alice);
        bytes memory action =
            abi.encodeCall(account.setSignersAndMigrate4337, (next, proofs, address(implementation), ""));
        PackedUserOperation memory op = _op(alice, "", action);
        op.signature = _hybrid(aliceKey, original, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(model.pendingDelegate(alice), address(implementation));
        assertEq(account.updateNonce(), 2);
        _assertSigners(account, next);
    }
}
