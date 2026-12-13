// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {IVerifier} from "../../src/IVerifier.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanFrameOnlyAccount} from "../../src/frame/LeanFrameOnlyAccount.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameModel} from "./FrameModel.sol";
import {AcceptsEverything, ThirdScheme} from "./Frames.t.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// @notice The account's real storage and validation logic with modeled Frames instructions.
contract LeanFrameOnlyAccountHarness is LeanFrameOnlyAccount {
    FrameModel immutable MODEL;

    constructor(Signer[] memory initialSigners, address frameHelper_, FrameModel model)
        LeanFrameOnlyAccount(initialSigners, frameHelper_)
    {
        MODEL = model;
    }

    function _sigHash() internal view override returns (bytes32) {
        return MODEL.sigHash();
    }

    function _hasClaim(address verifier, bytes32 key, bytes32 message) internal view override returns (bool) {
        return MODEL.hasClaim(verifier, key, message);
    }

    function _allowedScope() internal view override returns (uint256) {
        return MODEL.allowedScope();
    }

    function _approve(uint256 scope) internal override {
        MODEL.approve(scope);
    }

    function _setSelfDelegate(address delegate) internal override {
        MODEL.setSelfDelegate(delegate);
    }
}

/// Test Frames-only accounts and same-address handoff to the ERC-4337 extension. The model copies runtime
/// code to an EOA to stand in for native delegation. It does not execute or enforce the raw delegation marker.
contract FrameOnlyTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    LeanFrameOnlyAccountHarness onlyCode;
    LeanFrameOnlyAccount account;

    function setUp() public override {
        super.setUp();
        onlyCode = new LeanFrameOnlyAccountHarness(new LeanFrameOnlyAccount.Signer[](0), frameHelper, model);
        account = LeanFrameOnlyAccount(payable(alice));
        vm.deal(alice, 10 ether);
    }

    // ------------------------------------------------------------------ helpers

    /// Model default-code approval and delegation, then run the real initializer as the sender.
    function _installDelegate(address sender, address delegate, LeanFrameOnlyAccount.Signer[] memory signers) internal {
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(sender);
        model.approve(APPROVE_EXECUTION_AND_PAYMENT);
        vm.etch(sender, delegate.code);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanFrameOnlyAccount.initialize, (signers))));
    }

    /// The transaction by which an EOA becomes this account: both claims, the approval of the default code, the
    /// set-delegate operation, then `initialize` in a SENDER frame.
    function _migrate(LeanSphincsSigner.Key memory key)
        internal
        returns (LeanFrameOnlyAccount.Signer[] memory signers)
    {
        signers = _hybridSigners(alice, key);
        _proved(true, key);
        _installDelegate(alice, address(onlyCode), signers);
    }

    // ------------------------------------------------------------------ an EOA becomes the account

    function test_anEoaBecomesTheAccountInOneTransaction() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = _migrate(key);
        _assertSigners(account, signers);

        // a transaction afterwards: both claims, the VERIFY frame, a payment
        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    function test_initialize_emitsTheSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, key);
        _proved(true, key);
        _delegate(address(onlyCode));
        vm.expectEmit(alice);
        emit LeanFrameOnlyAccount.SignerAdded(ecdsaVerifier, aliceBytes);
        vm.expectEmit(alice);
        emit LeanFrameOnlyAccount.SignerAdded(leanSphincsVerifier, _publicKey(key));
        vm.prank(alice);
        account.initialize(signers);
    }

    /// An account without ECDSA from the start: one leanSphincs signer.
    function test_anAccountOfOneLeanSphincsSigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        _proved(true, key);
        _installDelegate(alice, address(onlyCode), signers);

        _proved(false, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_bobBootstrapsAndRotatesUsingFrames() public {
        (address bob, uint256 bobEcdsaKey) = makeAddrAndKey("bob");
        LeanFrameOnlyAccount bobAccount = LeanFrameOnlyAccount(payable(bob));
        LeanSphincsSigner.Key memory original = _key("bob original");
        LeanSphincsSigner.Key memory replacement = _key("bob replacement");
        LeanFrameOnlyAccount.Signer[] memory initial = factory.leanSphincsSigners(original.pkSeed, original.pkRoot);
        LeanFrameOnlyAccount.Signer[] memory updated =
            factory.leanSphincsSigners(replacement.pkSeed, replacement.pkRoot);
        assertEq(bob.code.length, 0);
        vm.deal(bob, 10 ether);

        bytes32 digest = _begin(bob);
        _proveEcdsa(bobEcdsaKey, 0, digest);
        _proveLeanSphincs(original, 0, digest);
        _installDelegate(bob, address(onlyCode), initial);

        bytes memory rotate = abi.encodeCall(LeanFrameOnlyAccount.setSigners, (updated));
        digest = _begin(bob);
        _proveLeanSphincs(original, 0, digest);
        _verify(bob, APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(bob, 0, rotate), "the new signer must prove possession");
        _assertSigners(bobAccount, initial);

        digest = _begin(bob);
        _proveLeanSphincs(original, 0, digest);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(bob, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(bob, 0, rotate));
        _assertSigners(bobAccount, updated);

        digest = _begin(bob);
        _proveLeanSphincs(original, 0, digest);
        _verifyReverts(bob, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, leanSphincsProof, keccak256(updated[0].key)));

        digest = _begin(bob);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(bob, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    function test_danDeploysAStandaloneFramesAccountAndSpends() public {
        LeanSphincsSigner.Key memory key = _key("dan");
        LeanFrameOnlyAccount.Signer[] memory initial = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes32 salt = keccak256("dan");
        bytes32 initCodeHash = keccak256(
            abi.encodePacked(type(LeanFrameOnlyAccountHarness).creationCode, abi.encode(initial, frameHelper, model))
        );
        address dan = vm.computeCreate2Address(salt, initCodeHash, address(this));
        assertEq(dan.code.length, 0);
        vm.deal(dan, 10 ether);

        _proveLeanSphincs(key, 0, _begin(dan));
        // Model the DEFAULT deploy frame with a CREATE2 by this test contract acting as the deployer.
        LeanFrameOnlyAccount danAccount = new LeanFrameOnlyAccountHarness{salt: salt}(initial, frameHelper, model);
        assertEq(address(danAccount), dan);
        _assertSigners(danAccount, initial);
        _verify(dan, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(dan.balance, 9 ether);
        assertEq(recipient.balance, 1 ether);
    }

    function test_danRotatesSignersWithoutRedelegating() public {
        LeanSphincsSigner.Key memory original = _key("dan");
        LeanSphincsSigner.Key memory replacement = _key("dan replacement");
        LeanFrameOnlyAccount.Signer[] memory initial = factory.leanSphincsSigners(original.pkSeed, original.pkRoot);
        LeanFrameOnlyAccount.Signer[] memory next = factory.leanSphincsSigners(replacement.pkSeed, replacement.pkRoot);
        LeanFrameOnlyAccount danAccount = new LeanFrameOnlyAccountHarness(initial, frameHelper, model);
        address dan = address(danAccount);
        bytes32 codeHash = dan.codehash;
        model.setRefuseDelegation(true); // A deployed contract cannot use SETSELFDELEGATE.

        bytes32 digest = _begin(dan);
        _proveLeanSphincs(original, 0, digest);
        _proveLeanSphincs(replacement, 0, digest);
        _verify(dan, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(dan, 0, abi.encodeCall(LeanFrameOnlyAccount.setSigners, (next))));
        assertEq(dan.codehash, codeHash);
        _assertSigners(danAccount, next);

        _proveLeanSphincs(original, 0, _begin(dan));
        _verifyReverts(dan, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, leanSphincsProof, keccak256(next[0].key)));
        _proveLeanSphincs(replacement, 0, _begin(dan));
        _verify(dan, APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_constructorRequiresThePinnedFrameHelper() public {
        LeanFrameOnlyAccount.Signer[] memory noSigners = new LeanFrameOnlyAccount.Signer[](0);
        vm.expectRevert(LeanFrameOnlyAccount.FrameInstructionFailed.selector);
        new LeanFrameOnlyAccount(noSigners, recipient);
        vm.expectRevert(LeanFrameOnlyAccount.FrameInstructionFailed.selector);
        new LeanFrameOnlyAccount(noSigners, address(counter));
    }

    function test_carterBootstrapsTheDualAccountAndSpendsThroughBothTransports() public {
        (address carter, uint256 carterEcdsaKey) = makeAddrAndKey("carter");
        LeanAccount carterAccount = LeanAccount(payable(carter));
        LeanSphincsSigner.Key memory key = _key("carter");
        LeanFrameOnlyAccount.Signer[] memory initial = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        assertEq(carter.code.length, 0);
        vm.deal(carter, 10 ether);

        bytes32 digest = _begin(carter);
        _proveEcdsa(carterEcdsaKey, 0, digest);
        _proveLeanSphincs(key, 0, digest);
        _installDelegate(carter, address(frameCode), initial);
        _assertSigners(carterAccount, initial);

        PackedUserOperation memory op = _pay(carterAccount, 1 ether);
        assertEq(op.sender, carter);
        assertEq(op.initCode.length, 0);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        _proveLeanSphincs(key, 0, _begin(carter));
        _verify(carter, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 2 ether);
        _assertSigners(carterAccount, initial);
    }

    /// A signer of a third scheme: the account needs the claim that scheme's verifier names.
    function test_anAccountWithASignerOfAThirdScheme() public {
        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(proofVerifier);
        bytes32 thirdKey = keccak256("a key");
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](2);
        signers[0] = _signer(ecdsaVerifier, aliceBytes);
        signers[1] = _signer(third, abi.encodePacked(thirdKey));
        _delegate(address(onlyCode));

        // without the claim of the third scheme, the signers are not taken
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(1, proofVerifier, thirdKey));
        account.initialize(signers);

        model.proofFrame(proofVerifier, thirdKey, 0, "");
        vm.prank(alice);
        account.initialize(signers);
        _assertSigners(account, signers);

        sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, proofVerifier, thirdKey));
        model.proofFrame(proofVerifier, thirdKey, 0, "");
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    // ------------------------------------------------------------------ what initialize refuses

    function test_initialize_isByTheAccountAlone() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, key);
        _proved(true, key);
        _delegate(address(onlyCode));
        address[3] memory callers = [address(this), address(entryPoint), FRAME_ENTRY_POINT];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanFrameOnlyAccount.NotSelf.selector);
            account.initialize(signers);
        }
        assertEq(account.signers().length, 0);
    }

    function test_initialize_isOnce() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = _migrate(key);
        vm.prank(alice);
        vm.expectRevert(LeanFrameOnlyAccount.AlreadyInitialized.selector);
        account.initialize(signers);
    }

    /// A key that has not signed the transaction is not made a signer: the account would be lost with it.
    function test_initialize_needsTheClaimOfEverySigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory publicKey = _publicKey(key);
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, key);
        _delegate(address(onlyCode));

        // the ECDSA claim alone
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(publicKey)));
        account.initialize(signers);

        // the leanSphincs claim alone
        _proved(false, key);
        vm.prank(alice);
        vm.expectRevert(_missing(0, SECP256K1_VERIFIER, aliceWord));
        account.initialize(signers);

        // the claim of another leanSphincs key
        _proved(true, _key("bob"));
        vm.prank(alice);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(publicKey)));
        account.initialize(signers);

        assertEq(account.signers().length, 0);
    }

    function test_initialize_refusesListsNoAccountCanHave() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _proved(true, key);
        _delegate(address(onlyCode));

        // none
        vm.prank(alice);
        vm.expectRevert(LeanFrameOnlyAccount.NoSigners.selector);
        account.initialize(new LeanFrameOnlyAccount.Signer[](0));

        // an ECDSA key that is not 20 bytes
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, key);
        signers[0].key = abi.encodePacked(alice, uint8(0));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(LeanFrameOnlyAccount.InvalidKey.selector, ecdsaVerifier, signers[0].key));
        account.initialize(signers);

        // the same signer twice
        signers = _hybridSigners(alice, key);
        signers[1] = signers[0];
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(LeanFrameOnlyAccount.DuplicateSigner.selector, ecdsaVerifier, aliceBytes)
        );
        account.initialize(signers);

        // a scheme without a verifier for frame transactions
        signers = _hybridSigners(alice, key);
        signers[1].verifier = IVerifier(address(counter));
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(LeanFrameOnlyAccount.InvalidKey.selector, signers[1].verifier, signers[1].key)
        );
        account.initialize(signers);

        // A scheme with a proof verifier but a zero claim key.
        ThirdScheme third = new ThirdScheme(address(new AcceptsEverything()));
        signers[1] = _signer(third, abi.encode(bytes32(0)));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(LeanFrameOnlyAccount.InvalidKey.selector, third, signers[1].key));
        account.initialize(signers);

        assertEq(account.signers().length, 0);
    }

    // ------------------------------------------------------------------ the VERIFY frame

    function test_verifyFrame_needsEverySigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _migrate(key);

        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, leanSphincsProof, keccak256(_publicKey(key))));

        _proved(false, key);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceWord));
    }

    function test_verifyFrame_isForTheFrameEntryPoint() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _migrate(key);
        _proved(true, key);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.expectRevert(LeanFrameOnlyAccount.NotFrameEntryPoint.selector);
        account.verifyFrame();
        vm.prank(alice);
        vm.expectRevert(LeanFrameOnlyAccount.NotFrameEntryPoint.selector);
        account.verifyFrame();
    }

    function test_verifyFrame_withoutSignersOrFlags() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _delegate(address(onlyCode));
        _proved(true, key);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, LeanFrameOnlyAccount.NoSigners.selector);

        _migrate(key);
        _proved(true, key);
        _verifyReverts(alice, 0, LeanFrameOnlyAccount.NothingToApprove.selector);
    }

    // ------------------------------------------------------------------ shared signer storage

    /// Either implementation reads the same signers after a change of delegation.
    function test_theSignersOfLeanAccountAreFoundHere() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, key);
        _delegate(address(frameCode));
        vm.prank(alice, alice);
        LeanAccount(payable(alice)).initialize4337(signers);

        _delegate(address(onlyCode));
        _assertSigners(account, signers);
        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// The account preserves its signers and Frame validation after switching to the combined implementation.
    function test_theAccountLeavesForLeanAccount() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = _migrate(key);

        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        vm.expectEmit(alice);
        emit LeanFrameOnlyAccount.SelfDelegated(address(frameCode));
        assertTrue(_senderFrame(alice, 0, abi.encodeCall(LeanFrameOnlyAccount.setSelfDelegate, (address(frameCode)))));
        assertEq(model.pendingDelegate(alice), address(frameCode));

        // what the protocol does when the frame ends
        _delegate(address(frameCode));
        _assertSigners(account, signers);
        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    // ------------------------------------------------------------------ what setSelfDelegate refuses

    function test_setSelfDelegate_refuses() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _migrate(key);
        _proved(true, key);

        // anyone but the account
        vm.expectRevert(LeanFrameOnlyAccount.NotSelf.selector);
        account.setSelfDelegate(address(frameCode));

        // an address without code
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(LeanFrameOnlyAccount.InvalidDelegate.selector, recipient));
        account.setSelfDelegate(recipient);

        // a delegation
        address delegated = makeAddr("delegated");
        vm.etch(delegated, abi.encodePacked(hex"ef0100", address(frameCode)));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(LeanFrameOnlyAccount.InvalidDelegate.selector, delegated));
        account.setSelfDelegate(delegated);

        // a transaction that does not prove every claim
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(_publicKey(key))));
        account.setSelfDelegate(address(frameCode));

        assertEq(model.pendingDelegate(alice), address(0));
    }

    // ------------------------------------------------------------------ what is not there, and what is

    /// Frames-only accounts do not expose the ERC-4337 or UUPS entry points.
    function test_noUserOperationsOrUups() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _migrate(key);
        bytes4[5] memory selectors = [
            BaseAccount.validateUserOp.selector,
            BaseAccount.execute.selector,
            LeanAccount.initialize4337.selector,
            LeanAccount.setSigners4337.selector,
            UUPSUpgradeable.upgradeToAndCall.selector
        ];
        for (uint256 i = 0; i < selectors.length; i++) {
            vm.prank(alice);
            (bool ok,) = alice.call(abi.encodePacked(selectors[i], new bytes(320)));
            assertFalse(ok);
        }
    }

    function test_theAccountReceives() public {
        _migrate(_key("alice"));
        uint256 before = alice.balance;
        (bool ok,) = alice.call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(alice.balance, before + 1 ether);

        (, bytes memory answer) = alice.call(
            abi.encodeWithSignature("onERC721Received(address,address,uint256,bytes)", address(0), address(0), 0, "")
        );
        assertEq(bytes4(answer), bytes4(0x150b7a02));
    }
}
