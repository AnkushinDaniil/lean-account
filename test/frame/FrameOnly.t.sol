// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";

import {IVerifier} from "../../src/IVerifier.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanFrameAccount} from "../../src/frame/LeanFrameAccount.sol";
import {LeanFrameOnlyAccount} from "../../src/frame/LeanFrameOnlyAccount.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameModel} from "./FrameModel.sol";
import {AcceptsEverything, ThirdScheme} from "./Frames.t.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// @notice LeanFrameOnlyAccount with its instructions of EIP-8141 and EIP-7851 answered by a FrameModel.
///         Everything else is the contract's own code. The contract itself is abstract: it uses the instructions
///         as the EVM's own, and no compiler emits them yet. (Here APPROVE and SETSELFDELEGATE return, where the
///         instructions end the frame and the call; the account does nothing after either.)
contract LeanFrameOnlyAccountHarness is LeanFrameOnlyAccount {
    FrameModel immutable MODEL;

    constructor(LeanFrameAccount.FrameVerifiers memory verifiers, FrameModel model)
        LeanFrameOnlyAccount(
            address(verifiers.ecdsaVerifier),
            verifiers.secp256k1Verifier,
            address(verifiers.leanSphincsVerifier),
            verifiers.leanSphincsProof
        )
    {
        MODEL = model;
    }

    function txparam(uint256 param) internal view override returns (uint256) {
        // the signature hash; the index of the frame that runs is not modelled
        return param == TX_SIG_HASH ? uint256(MODEL.sigHash()) : 0;
    }

    function frameparam(uint256, uint256) internal view override returns (uint256) {
        // the only field the account reads: the scope its VERIFY frame allows
        return MODEL.allowedScope();
    }

    function hasclaim(address verifier, bytes32 key, bytes32 message) internal view override returns (bool) {
        return MODEL.hasClaim(verifier, key, message);
    }

    function approve(uint256 scope) internal override {
        MODEL.approve(scope);
    }

    function setselfdelegate(address delegate) internal override {
        require(MODEL.setSelfDelegate(delegate), InvalidDelegate(delegate));
    }
}

/// LeanFrameOnlyAccount: an EOA with the frame part of the account as its code, and nothing of ERC-4337. As in
/// Delegation.t.sol, the EOA is Alice's address with the code of the contract put at it, and the instructions are
/// answered by the model of the transaction.
contract FrameOnlyTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    /// LeanFrameOnlyAccount, with its instructions answered by the model.
    LeanFrameOnlyAccountHarness onlyCode;

    /// Alice's EOA, and the same address as a LeanAccount: LeanFrameOnlyAccount writes the type of a signer again
    /// (it imports nothing), and takes the signers of LeanAccount by the same call.
    LeanFrameOnlyAccount account;
    LeanAccount asLeanAccount;
    bytes aliceBytes;
    bytes32 aliceWord;

    function setUp() public override {
        super.setUp();
        onlyCode = new LeanFrameOnlyAccountHarness(_frameVerifiers(), model);
        asLeanAccount = LeanAccount(payable(alice));
        account = LeanFrameOnlyAccount(payable(alice));
        aliceBytes = abi.encodePacked(alice);
        aliceWord = bytes32(uint256(uint160(alice)));
        vm.deal(alice, 10 ether);
    }

    // ------------------------------------------------------------------ helpers

    function _delegate(address code_) internal {
        vm.etch(alice, code_.code);
    }

    /// A frame transaction of Alice with the claims of her ECDSA key (when `ecdsa`) and of `key`.
    function _proved(bool ecdsa, LeanSphincsSigner.Key memory key) internal returns (bytes32 sigHash) {
        sigHash = _begin(alice);
        if (ecdsa) _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
    }

    /// The VERIFY frame of an EOA without code: the default code of EIP-8141 approves on the ECDSA claim. The
    /// default code is the protocol's and is not modelled; this records its approval.
    function _defaultCodeApproves() internal {
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);
        vm.prank(alice);
        model.approve(APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// The transaction by which an EOA becomes this account: both claims, the approval of the default code, the
    /// set-delegate operation, then `initialize` in a SENDER frame.
    function _migrate(LeanSphincsSigner.Key memory key) internal returns (LeanAccount.Signer[] memory signers) {
        signers = _hybridSigners(alice, key);
        _proved(true, key);
        _defaultCodeApproves();
        _delegate(address(onlyCode));
        assertTrue(_senderFrame(alice, 0, abi.encodeCall(LeanAccount.initialize, (signers))));
    }

    function _missing(uint256 signer, address verifier, bytes32 key) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(LeanFrameOnlyAccount.MissingClaim.selector, signer, verifier, key);
    }

    // ------------------------------------------------------------------ an EOA becomes the account

    function test_anEoaBecomesTheAccountInOneTransaction() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount.Signer[] memory signers = _migrate(key);
        _assertSigners(asLeanAccount, signers);

        // a transaction afterwards: both claims, the VERIFY frame, a payment
        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    function test_initialize_emitsTheSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount.Signer[] memory signers = _hybridSigners(alice, key);
        _proved(true, key);
        _delegate(address(onlyCode));
        vm.expectEmit(alice);
        emit LeanFrameOnlyAccount.SignerAdded(address(ecdsaVerifier), aliceBytes);
        vm.expectEmit(alice);
        emit LeanFrameOnlyAccount.SignerAdded(address(leanSphincsVerifier), _publicKey(key));
        vm.prank(alice);
        asLeanAccount.initialize(signers);
    }

    /// An account without ECDSA from the start: one leanSphincs signer.
    function test_anAccountOfOneLeanSphincsSigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount.Signer[] memory signers = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        _proved(true, key);
        _defaultCodeApproves();
        _delegate(address(onlyCode));
        assertTrue(_senderFrame(alice, 0, abi.encodeCall(LeanAccount.initialize, (signers))));

        _proved(false, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// A signer of a third scheme: the account needs the claim that scheme's verifier names.
    function test_anAccountWithASignerOfAThirdScheme() public {
        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(proofVerifier);
        bytes32 thirdKey = keccak256("a key");
        LeanAccount.Signer[] memory signers = new LeanAccount.Signer[](2);
        signers[0] = _signer(ecdsaVerifier, aliceBytes);
        signers[1] = _signer(third, abi.encodePacked(thirdKey));
        _delegate(address(onlyCode));

        // without the claim of the third scheme, the signers are not taken
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(1, proofVerifier, thirdKey));
        asLeanAccount.initialize(signers);

        model.proofFrame(proofVerifier, thirdKey, 0, "");
        vm.prank(alice);
        asLeanAccount.initialize(signers);
        _assertSigners(asLeanAccount, signers);

        sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, proofVerifier, thirdKey));
        model.proofFrame(proofVerifier, thirdKey, 0, "");
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    // ------------------------------------------------------------------ what initialize refuses

    function test_initialize_isByTheAccountAlone() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount.Signer[] memory signers = _hybridSigners(alice, key);
        _proved(true, key);
        _delegate(address(onlyCode));
        address[3] memory callers = [address(this), address(entryPoint), FRAME_ENTRY_POINT];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanFrameOnlyAccount.NotSelf.selector);
            asLeanAccount.initialize(signers);
        }
        assertEq(account.signers().length, 0);
    }

    function test_initialize_isOnce() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount.Signer[] memory signers = _migrate(key);
        vm.prank(alice);
        vm.expectRevert(LeanFrameOnlyAccount.AlreadyInitialized.selector);
        asLeanAccount.initialize(signers);
    }

    /// A key that has not signed the transaction is not made a signer: the account would be lost with it.
    function test_initialize_needsTheClaimOfEverySigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory publicKey = _publicKey(key);
        LeanAccount.Signer[] memory signers = _hybridSigners(alice, key);
        _delegate(address(onlyCode));

        // the ECDSA claim alone
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(publicKey)));
        asLeanAccount.initialize(signers);

        // the leanSphincs claim alone
        _proved(false, key);
        vm.prank(alice);
        vm.expectRevert(_missing(0, SECP256K1_VERIFIER, aliceWord));
        asLeanAccount.initialize(signers);

        // the claim of another leanSphincs key
        _proved(true, _key("bob"));
        vm.prank(alice);
        vm.expectRevert(_missing(1, leanSphincsProof, keccak256(publicKey)));
        asLeanAccount.initialize(signers);

        assertEq(account.signers().length, 0);
    }

    function test_initialize_refusesListsNoAccountCanHave() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _proved(true, key);
        _delegate(address(onlyCode));

        // none
        vm.prank(alice);
        vm.expectRevert(LeanFrameOnlyAccount.NoSigners.selector);
        asLeanAccount.initialize(new LeanAccount.Signer[](0));

        // an ECDSA key that is not 20 bytes
        LeanAccount.Signer[] memory signers = _hybridSigners(alice, key);
        signers[0].key = abi.encodePacked(alice, uint8(0));
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(LeanFrameOnlyAccount.InvalidKey.selector, ecdsaVerifier, signers[0].key)
        );
        asLeanAccount.initialize(signers);

        // the same signer twice
        signers = _hybridSigners(alice, key);
        signers[1] = signers[0];
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(LeanFrameOnlyAccount.DuplicateSigner.selector, ecdsaVerifier, aliceBytes)
        );
        asLeanAccount.initialize(signers);

        // a scheme without a verifier for frame transactions
        signers = _hybridSigners(alice, key);
        signers[1].verifier = IVerifier(address(counter));
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(LeanFrameOnlyAccount.NoFrameVerifier.selector, 1));
        asLeanAccount.initialize(signers);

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

    // ------------------------------------------------------------------ the same account as LeanFrameAccount

    /// The signers LeanFrameAccount wrote are this code's, and a transaction valid for one is valid for the other.
    function test_theSignersOfLeanFrameAccountAreFoundHere() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount.Signer[] memory signers = _hybridSigners(alice, key);
        _delegate(address(frameCode));
        vm.prank(alice, alice);
        asLeanAccount.initialize(signers);

        _delegate(address(onlyCode));
        _assertSigners(asLeanAccount, signers);
        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// The signers this code wrote are LeanFrameAccount's: the account leaves by `setSelfDelegate`.
    function test_theAccountLeavesForLeanFrameAccount() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount.Signer[] memory signers = _migrate(key);

        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
        vm.expectEmit(alice);
        emit LeanFrameOnlyAccount.SelfDelegated(address(frameCode));
        assertTrue(_senderFrame(alice, 0, abi.encodeCall(LeanFrameOnlyAccount.setSelfDelegate, (address(frameCode)))));
        assertEq(model.pendingDelegate(alice), address(frameCode));

        // what the protocol does when the frame ends
        _delegate(address(frameCode));
        _assertSigners(asLeanAccount, signers);
        _proved(true, key);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_frameClaim_isLeanFrameAccounts() public view {
        bytes memory publicKey = _publicKey(_key("alice"));
        (address verifier, bytes32 key) = onlyCode.frameClaim(address(ecdsaVerifier), aliceBytes);
        (address verifier_, bytes32 key_) = frameCode.frameClaim(ecdsaVerifier, aliceBytes);
        assertEq(verifier, verifier_);
        assertEq(key, key_);
        (verifier, key) = onlyCode.frameClaim(address(leanSphincsVerifier), publicKey);
        (verifier_, key_) = frameCode.frameClaim(leanSphincsVerifier, publicKey);
        assertEq(verifier, verifier_);
        assertEq(key, key_);
        (verifier,) = onlyCode.frameClaim(address(counter), publicKey);
        assertEq(verifier, address(0));
    }

    /// What LeanFrameOnlyAccount writes again, since it imports nothing, is what the rest of the code has.
    function test_whatIsWrittenAgainIsTheSame() public view {
        assertEq(LeanFrameOnlyAccount.initialize.selector, LeanAccount.initialize.selector, "the type of a signer");
        assertEq(LeanFrameOnlyAccount.signers.selector, LeanAccount.signers.selector);
        assertEq(LeanFrameOnlyAccount.frameClaim.selector, LeanFrameAccount.frameClaim.selector);
        assertEq(LeanFrameOnlyAccount.SignerAdded.selector, LeanAccount.SignerAdded.selector);
        assertEq(LeanFrameOnlyAccount.SelfDelegated.selector, LeanFrameAccount.SelfDelegated.selector);
        bytes4[4] memory ids = [bytes4(0x01ffc9a7), 0x150b7a02, 0x4e2312e0, 0xffffffff];
        for (uint256 i = 0; i < ids.length; i++) {
            assertEq(onlyCode.supportsInterface(ids[i]), realFrameCode.supportsInterface(ids[i]));
        }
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

    /// Nothing of ERC-4337, and no way to change the signers.
    function test_noUserOperationsAndNoRotation() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _migrate(key);
        bytes4[5] memory selectors = [
            BaseAccount.validateUserOp.selector,
            BaseAccount.execute.selector,
            LeanAccount.addSigner.selector,
            LeanAccount.removeSigner.selector,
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
