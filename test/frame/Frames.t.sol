// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

import {IVerifier} from "../../src/IVerifier.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountFactory} from "../../src/LeanAccountFactory.sol";
import {FrameCode} from "../../src/frame/FrameCode.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {LeanFrameOnlyAccount} from "../../src/frame/LeanFrameOnlyAccount.sol";
import {IFrameVerifier} from "../../src/frame/IFrameVerifier.sol";
import {FrameModel} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// A scheme whose verifier knows nothing of frame transactions.
contract NoFrameVerifier is IVerifier {
    function isKey(bytes calldata) external pure returns (bool) {
        return true;
    }

    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bool) {
        return true;
    }
}

/// A third scheme, whose verifier says what its claim is in frame transactions: here the key itself, proved by a
/// verifier of its own.
contract ThirdScheme is IVerifier, IFrameVerifier {
    address immutable PROOF_VERIFIER;

    constructor(address proofVerifier) {
        PROOF_VERIFIER = proofVerifier;
    }

    function isKey(bytes calldata key) external pure returns (bool) {
        return key.length == 32;
    }

    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bool) {
        return true;
    }

    function frameClaim(bytes calldata key) external view returns (address, bytes32) {
        return (PROOF_VERIFIER, bytes32(key));
    }
}

/// A verifier of PROOF frames that accepts every proof.
contract AcceptsEverything {
    fallback() external {}
}

/// Exercise the dual account through a modeled Frames transaction and the ERC-4337 EntryPoint.
contract FramesTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    /// Makes accounts whose code is LeanAccount with the model's answers.
    LeanAccountFactory frameFactory;

    function setUp() public override {
        super.setUp();
        frameFactory = new LeanAccountFactory(frameCode, ecdsaVerifier, leanSphincsVerifier);
    }

    // ------------------------------------------------------------------ helpers

    function _frameAccount(LeanFrameOnlyAccount.Signer[] memory signers) internal returns (LeanAccount account) {
        account = LeanAccount(payable(address(frameFactory.createAccount(signers))));
        vm.deal(address(account), 10 ether);
    }

    function _verify(LeanAccount account, uint256 flags) internal {
        _verify(address(account), flags);
    }

    function _verifyReverts(LeanAccount account, uint256 flags, bytes memory err) internal {
        _verifyReverts(address(account), flags, err);
    }

    function _verifyReverts(LeanAccount account, uint256 flags, bytes4 err) internal {
        _verifyReverts(address(account), flags, err);
    }

    // ------------------------------------------------------------------ the default account

    /// A frame transaction of a default account: two PROOF frames, the VERIFY frame, a payment.
    function test_frameTransaction() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_hybridSigners(alice, key));

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(model.senderApproved());
        assertEq(model.payer(), address(account));

        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
        assertEq(address(account).balance, 9 ether);
    }

    /// The claim of every signer, on the signature hash of this transaction, by the verifier its scheme names.
    function test_verifyFrame_needsTheClaimOfEverySigner() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_hybridSigners(alice, key));
        bytes32 ecdsaKey = bytes32(uint256(uint160(alice)));
        bytes32 leanSphincsKey = keccak256(_publicKey(key));
        bytes memory noEcdsa =
            abi.encodeWithSelector(LeanFrameOnlyAccount.MissingClaim.selector, 0, SECP256K1_VERIFIER, ecdsaKey);
        bytes memory noLeanSphincs =
            abi.encodeWithSelector(LeanFrameOnlyAccount.MissingClaim.selector, 1, leanSphincsProof, leanSphincsKey);

        // no PROOF frame at all
        bytes32 sigHash = _begin(address(account));
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noEcdsa);

        // one of the two
        _begin(address(account));
        _proveLeanSphincs(key, 0, model.sigHash());
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noEcdsa);
        _begin(address(account));
        _proveEcdsa(aliceKey, 0, model.sigHash());
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noLeanSphincs);

        // both, of an earlier transaction: its claims are not this one's
        bytes32 earlier = sigHash;
        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, earlier, earlier);
        _proveLeanSphincs(key, earlier, earlier);
        assertTrue(model.hasClaim(SECP256K1_VERIFIER, ecdsaKey, earlier));
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noEcdsa);

        // ECDSA of another key
        sigHash = _begin(address(account));
        (, uint256 malloryKey) = makeAddrAndKey("mallory");
        _proveEcdsa(malloryKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noEcdsa);

        // leanSphincs of another key
        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(_key("mallory"), 0, sigHash);
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noLeanSphincs);

        // the right keys, proved by a verifier that accepts everything: not the verifiers of the account's schemes
        sigHash = _begin(address(account));
        address anything = address(new AcceptsEverything());
        model.proofFrame(anything, ecdsaKey, 0, "");
        model.proofFrame(anything, leanSphincsKey, 0, "");
        _verifyReverts(account, APPROVE_EXECUTION_AND_PAYMENT, noEcdsa);
        assertFalse(model.senderApproved());

        // both, of this transaction
        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(model.senderApproved());
    }

    /// A PROOF frame whose signature is not valid makes the transaction invalid: no frame of it runs.
    function test_aProofThatDoesNotHoldInvalidatesTheTransaction() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_hybridSigners(alice, key));
        bytes32 sigHash = _begin(address(account));
        bytes memory invalid = abi.encodeWithSelector(FrameModel.Invalid.selector, "a claim does not hold");

        vm.expectRevert(invalid);
        this.proveEcdsa(aliceKey, 0, keccak256("another transaction"));
        bytes memory publicKey = _publicKey(key);
        bytes memory signature = key.sign(keccak256("another transaction"), 0);
        vm.expectRevert(invalid);
        model.proofFrame(leanSphincsProof, keccak256(publicKey), 0, abi.encodePacked(publicKey, signature));
        // the proof is the public key then the signature: not the signature alone
        signature = key.sign(sigHash, 0);
        vm.expectRevert(invalid);
        model.proofFrame(leanSphincsProof, keccak256(publicKey), 0, signature);
        model.proofFrame(leanSphincsProof, keccak256(publicKey), 0, abi.encodePacked(publicKey, signature));
    }

    function proveEcdsa(uint256 privateKey, bytes32 message, bytes32 hash) external {
        _proveEcdsa(privateKey, message, hash);
    }

    /// The account approves what the frame's flags allow, and those are part of what the signers signed.
    function test_verifyFrame_approvesWhatTheFlagsAllow() public {
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        LeanAccount account = _frameAccount(signers);

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _verify(account, APPROVE_EXECUTION);
        assertTrue(model.senderApproved());
        assertEq(model.payer(), address(0), "execution only");

        // a second VERIFY frame of the same transaction: the payment
        _verify(account, APPROVE_PAYMENT);
        assertEq(model.payer(), address(account));

        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(account, 0, LeanFrameOnlyAccount.NothingToApprove.selector);
        // the atomic batch flag is not an approval scope
        _verifyReverts(account, 4, LeanFrameOnlyAccount.NothingToApprove.selector);
    }

    /// One account pays for the transaction of another: each approves its part, on the claims of its own signers.
    function test_anAccountPaysForAnother() public {
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        LeanAccount sender = _frameAccount(signers);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(bob));
        LeanAccount sponsor = _frameAccount(signers);

        // the sponsor does not pay without the claim of its signer
        bytes32 sigHash = _begin(address(sender));
        _proveEcdsa(aliceKey, 0, sigHash);
        _verify(sender, APPROVE_EXECUTION);
        _verifyReverts(
            sponsor,
            APPROVE_PAYMENT,
            abi.encodeWithSelector(
                LeanFrameOnlyAccount.MissingClaim.selector, 0, SECP256K1_VERIFIER, bytes32(uint256(uint160(bob)))
            )
        );

        sigHash = _begin(address(sender));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveEcdsa(bobKey, 0, sigHash);
        _verify(sender, APPROVE_EXECUTION);
        _verify(sponsor, APPROVE_PAYMENT);
        assertEq(model.payer(), address(sponsor));

        // and it approves no execution for a transaction it does not send: the protocol refuses
        sigHash = _begin(address(sender));
        _proveEcdsa(bobKey, 0, sigHash);
        _verifyReverts(
            sponsor,
            APPROVE_EXECUTION,
            abi.encodeWithSelector(FrameModel.ApproveReverts.selector, "only the sender approves execution")
        );
    }

    function test_verifyFrame_onlyInAVerifyFrame() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_hybridSigners(alice, key));
        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        model.verifyFrame(APPROVE_EXECUTION_AND_PAYMENT);

        address[4] memory callers = [address(this), address(account), address(entryPoint), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanFrameOnlyAccount.NotFrameEntryPoint.selector);
            account.verifyFrame();
        }
        assertFalse(model.senderApproved());
    }

    /// The code of the accounts is not an account: it has no signer, and approves nothing.
    function test_verifyFrame_theImplementationApprovesNothing() public {
        LeanAccount implementation_ = LeanAccount(payable(address(frameFactory.implementation())));
        _begin(address(implementation_));
        _verifyReverts(implementation_, APPROVE_EXECUTION_AND_PAYMENT, LeanFrameOnlyAccount.NoSigners.selector);
    }

    function test_factory_refusesASchemeWithoutAFrameVerifier() public {
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](1);
        IVerifier verifier = new NoFrameVerifier();
        signers[0] = _signer(verifier, "a key");
        vm.expectRevert(abi.encodeWithSelector(LeanFrameOnlyAccount.InvalidKey.selector, verifier, "a key"));
        frameFactory.createAccount(signers);
    }

    // ------------------------------------------------------------------ the signers, by SENDER frames

    /// Dropping ECDSA: a frame transaction, proved by both keys, with a SENDER frame by which the account removes
    /// its ECDSA signer. The next transaction needs the leanSphincs claim alone.
    function test_dropEcdsa() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_hybridSigners(alice, key));

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(
            _senderFrame(
                address(account),
                0,
                abi.encodeCall(LeanFrameOnlyAccount.setSigners, (factory.leanSphincsSigners(key.pkSeed, key.pkRoot)))
            )
        );
        _assertSigners(account, factory.leanSphincsSigners(key.pkSeed, key.pkRoot));

        sigHash = _begin(address(account));
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    /// Adding a signer in Frames also requires a claim under the new key on the canonical transaction hash.
    function test_setSignersRequiresEveryNewClaim() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_hybridSigners(alice, key));
        (address guardian, uint256 guardianKey) = makeAddrAndKey("guardian");
        LeanFrameOnlyAccount.Signer[] memory next = new LeanFrameOnlyAccount.Signer[](3);
        LeanFrameOnlyAccount.Signer[] memory current = account.signers();
        next[0] = current[0];
        next[1] = current[1];
        next[2] = _signer(ecdsaVerifier, abi.encodePacked(guardian));
        bytes memory update = abi.encodeCall(LeanFrameOnlyAccount.setSigners, (next));

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(address(account), 0, update), "new signer has not proved possession");
        _assertSigners(account, current);

        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _proveEcdsa(guardianKey, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(address(account), 0, update));
        _assertSigners(account, next);

        bytes32 userOpHash = keccak256("user operation after native rotation");
        bytes memory oldSignature = _hybrid(aliceKey, key, userOpHash);
        assertEq(_validate(account, userOpHash, oldSignature), SIG_VALIDATION_FAILED);
        bytes memory newSignature = abi.encodePacked(oldSignature, _pack(_ecdsa(guardianKey, userOpHash)));
        assertEq(_validate(account, userOpHash, newSignature), SIG_VALIDATION_SUCCESS);

        sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verifyReverts(
            account,
            APPROVE_EXECUTION_AND_PAYMENT,
            abi.encodeWithSelector(
                LeanFrameOnlyAccount.MissingClaim.selector, 2, SECP256K1_VERIFIER, bytes32(uint256(uint160(guardian)))
            )
        );
    }

    // ------------------------------------------------------------------ from an account of today

    /// A PQ-only account can use UserOperations before Frames and later alternate between the two transports.
    function test_pqAccountUsesFramesWithoutMigrationAndKeeps4337() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        LeanAccount account = _frameAccount(signers);
        address originalImplementation = account.implementation();

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        bytes32 sigHash = _begin(address(account));
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 2 ether);

        op = _pay(account, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 3 ether);
        assertEq(account.implementation(), originalImplementation);
        _assertSigners(account, signers);
    }

    function test_4337RotationChangesTheSignerRequiredByFrames() public {
        LeanSphincsSigner.Key memory original = _key("alice");
        LeanSphincsSigner.Key memory replacement = _key("alice, second key");
        LeanAccount account = _frameAccount(factory.leanSphincsSigners(original.pkSeed, original.pkRoot));
        LeanFrameOnlyAccount.Signer[] memory next = factory.leanSphincsSigners(replacement.pkSeed, replacement.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = replacement.sign(account.setSignersHash(next), 0);
        account.proveSigners4337(next, proofs);

        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(LeanAccount.setSigners4337, (next, new bytes[](0))));
        op.signature = _pack(original.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        _assertSigners(account, next);

        _proveLeanSphincs(original, 0, _begin(address(account)));
        _verifyReverts(
            account,
            APPROVE_EXECUTION_AND_PAYMENT,
            abi.encodeWithSelector(
                LeanFrameOnlyAccount.MissingClaim.selector, 0, leanSphincsProof, keccak256(next[0].key)
            )
        );

        _proveLeanSphincs(replacement, 0, _begin(address(account)));
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
    }

    /// Alice can authorize a proxy upgrade via Frames and immediately use the same keys through ERC-4337.
    function test_proxyUpgradeThroughFramesKeeps4337Signers() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory initial = _hybridSigners(alice, key);
        LeanAccount account = _frameAccount(initial);
        bytes32 digest = _begin(address(account));
        _proveEcdsa(aliceKey, 0, digest);
        _proveLeanSphincs(key, 0, digest);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        bytes memory upgrade = abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (address(implementation), ""));
        assertTrue(_senderFrame(address(account), 0, upgrade));
        assertEq(account.implementation(), address(implementation));
        _assertSigners(account, initial);

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    // ------------------------------------------------------------------ the claims of the schemes

    /// What stands for a signature of each scheme in a frame transaction: for the two of a default account, what
    /// the code was deployed with; for another, what its verifier says, if it says anything.
    function test_frameClaim() public {
        bytes memory publicKey = abi.encodePacked(bytes18(keccak256("seed")), bytes18(keccak256("root")));
        (address verifier, bytes32 key) = frameCode.frameClaim(ecdsaVerifier, abi.encodePacked(alice));
        assertEq(verifier, SECP256K1_VERIFIER);
        assertEq(key, bytes32(uint256(uint160(alice))));
        (verifier, key) = frameCode.frameClaim(leanSphincsVerifier, publicKey);
        assertEq(verifier, leanSphincsProof);
        assertEq(key, keccak256(publicKey));

        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(proofVerifier);
        (verifier, key) = frameCode.frameClaim(third, abi.encodePacked(keccak256("a key")));
        assertEq(verifier, proofVerifier);
        assertEq(key, keccak256("a key"));

        (verifier, key) = frameCode.frameClaim(new NoFrameVerifier(), "a key");
        assertEq(verifier, address(0));
        assertEq(key, 0);
        (verifier, key) = frameCode.frameClaim(IVerifier(makeAddr("nothing")), "a key");
        assertEq(verifier, address(0));
    }

    /// An account with a signer of a third scheme: its frame transactions need the claim that scheme names.
    function test_aThirdSchemeNamesItsOwnClaim() public {
        address proofVerifier = address(new AcceptsEverything());
        ThirdScheme third = new ThirdScheme(proofVerifier);
        bytes32 thirdKey = keccak256("a key");
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](2);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        signers[1] = _signer(third, abi.encodePacked(thirdKey));
        LeanAccount account = _frameAccount(signers);

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(
            account,
            APPROVE_EXECUTION_AND_PAYMENT,
            abi.encodeWithSelector(LeanFrameOnlyAccount.MissingClaim.selector, 1, proofVerifier, thirdKey)
        );
        model.proofFrame(proofVerifier, thirdKey, 0, "");
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(model.senderApproved());
    }

    // ------------------------------------------------------------------ the same account, both ways

    /// A LeanAccount is a LeanAccount: it validates a user operation of the same signers.
    function test_theSameAccountValidatesUserOperations() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _frameAccount(_hybridSigners(alice, key));
        assertEq(address(account.entryPoint()), address(entryPoint));

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        bytes32 sigHash = _begin(address(account));
        _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verify(account, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 2 ether);
    }

    /// Where there are no frame transactions, the instructions of EIP-8141 are not instructions: `verifyFrame`
    /// reverts, and the account is a LeanAccount and nothing more.
    function test_withoutFrameTransactions_verifyFrameReverts() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, key);
        LeanAccount account = _create(signers);

        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(LeanFrameOnlyAccount.FrameInstructionFailed.selector);
        account.verifyFrame{gas: 500_000}();

        bytes32 userOpHash = keccak256("an operation");
        assertEq(_validate(account, userOpHash, _hybrid(aliceKey, key, userOpHash)), SIG_VALIDATION_SUCCESS);
    }

    /// The shared helper is the exact code compiled by script/yul.py.
    function test_theAccountUsesTheSharedHelper() public {
        address helper = implementation.frameHelper();
        assertEq(helper, frameHelper);
        assertEq(helper.code, FrameCode.FRAME_HELPER_RUNTIME);
        // an account, a proxy to that code, reaches the same helper
        LeanAccount account = _aliceAccount(_key("alice"));
        assertEq(account.frameHelper(), frameHelper);
    }

    function test_theAccountRejectsAnUnrecognizedHelper() public {
        address otherHelper = address(new AcceptsEverything());
        vm.expectRevert(LeanFrameOnlyAccount.FrameInstructionFailed.selector);
        new LeanAccount(entryPoint, otherHelper);
    }

    /// The instructions EIP-8141 bans in the validation of a transaction of the public mempool that are never
    /// executed by an account at all are not in its code: nothing that reads the block or a balance, creates,
    /// delegates or destroys. (SSTORE and GAS are in the code, for what the account does after validation: the
    /// signers it stores, the gas it passes to the calls of a user operation.)
    function test_theCodeHasNoInstructionBannedInValidation() public view {
        bytes memory code = address(implementation).code;
        uint256 end = code.length - 2 - ((uint256(uint8(code[code.length - 2])) << 8) | uint8(code[code.length - 1]));
        assertEq(uint8(code[end]), 0xa2, "the metadata: a CBOR map of two entries");
        assertEq(uint8(code[end - 1]), 0xfe, "INVALID before the metadata");
        uint256[256] memory count;
        for (uint256 i = 0; i < end - 1; i++) {
            uint8 op = uint8(code[i]);
            count[op]++;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
        // GASPRICE BLOCKHASH COINBASE TIMESTAMP NUMBER PREVRANDAO GASLIMIT BASEFEE BLOBBASEFEE SLOTNUM
        // CREATE CREATE2 SETDELEGATE INVALID SELFDESTRUCT BALANCE SELFBALANCE, and TLOAD TSTORE CALLCODE
        uint8[20] memory banned = [
            0x3a,
            0x40,
            0x41,
            0x42,
            0x43,
            0x44,
            0x45,
            0x48,
            0x4a,
            0x4b,
            0xf0,
            0xf5,
            0xf6,
            0xfe,
            0xff,
            0x31,
            0x47,
            0x5c,
            0x5d,
            0xf2
        ];
        for (uint256 i = 0; i < banned.length; i++) {
            assertEq(count[banned[i]], 0, string.concat("instruction ", vm.toString(banned[i])));
        }
        // the instructions of EIP-8141 are in the helper, not here
        assertEq(count[0xaa] + count[0xb0] + count[0xb1] + count[0xb2] + count[0xb3] + count[0xb4], 0);
        assertGt(count[0xf4], 0, "DELEGATECALL, to the helper");
    }
}
