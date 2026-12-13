// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {BunkerFrameSetup} from "./BunkerFrameSetup.sol";
import {BunkerFrameModel, Frame} from "./BunkerFrameModel.sol";
import {LeanBunkerAccount} from "../../../src/LeanBunkerAccount.sol";
import {LeanBunkerAccountFactory} from "../../../src/LeanBunkerAccountFactory.sol";
import {LeanBunkerFrameAccount} from "../../../src/frame/LeanBunkerFrameAccount.sol";
import {Reverter, TestToken} from "../../utils/BunkerTestAccounts.sol";

/// A verifier that accepts every claim: what a claim of the wrong verifier looks like.
contract AcceptAllVerifier {
    fallback() external {}
}

/// An application that burns all the gas it is given, and one that reverts.
contract Burner {
    fallback() external {
        while (true) {}
    }
}

/// The layout of the transactions of LeanBunkerFrameAccount, one rule at a time, with the account's code, its
/// instructions answered by test/bunker/frame/BunkerFrameModel.sol and its transactions run by
/// test/bunker/frame/BunkerFrameSetup.sol. These are results of a model: no client runs them.
contract LeanBunkerFrameAccountTest is BunkerFrameSetup {
    LeanBunkerFrameAccount a;
    address n1 = address(0x1001);
    address n2 = address(0x1002);
    address n3 = address(0x1003);

    function setUp() public virtual override {
        super.setUp();
        a = _frameAccount();
    }

    function _keys(address k) internal view returns (uint8) {
        return a.keys(k);
    }

    function _assertRotated(address signer, address next) internal view {
        assertEq(_keys(signer), 2, "signer retired");
        assertEq(_keys(next), 1, "next authorised");
    }

    function _assertUntouched() internal view {
        assertEq(_keys(rot), 1);
        assertEq(_keys(emg), 1);
        assertEq(_keys(n1), 0);
        assertEq(_keys(n2), 0);
    }

    /// `verifyFrame` of the transaction reverts with `err`, signed by `pk`.
    function _verifyReverts(Frame[] memory frames, uint256 pk, bytes memory err) internal {
        frames = _sign(address(a), frames, pk);
        _begin(address(a), frames);
        model.setCurrent(1);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(err);
        LeanBunkerFrameAccount(payable(frames[1].target)).verifyFrame();
    }

    function _layout(LeanBunkerFrameAccount.Layout check) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidLayout.selector, check);
    }

    function _verifyRejects(Frame[] memory frames, LeanBunkerFrameAccount.Layout check) internal {
        _verifyReverts(frames, ROT_PK, _layout(check));
    }

    // ============================================================ the transaction

    function test_standardTransaction_rotates() public {
        Frame[] memory f = _frames(address(a), rot, n1, _app(_call(address(0xCAFE), 1, "")));
        Result memory r = _signedRun(address(a), f, ROT_PK);
        assertTrue(r.valid, r.why);
        _assertRotated(rot, n1);
        assertEq(_keys(emg), 1, "the other key is untouched");
        assertEq(r.payer, address(a));
        assertEq(address(0xCAFE).balance, 1, "the application frame ran");
        for (uint256 i = 0; i < 4; i++) {
            assertEq(r.status[i], 1);
        }
        assertEq(r.stateGas[2], 97_920, "one new slot: keys[next]");
        assertEq(r.stateGas[3], 0);
    }

    function test_noApplicationFrames_rotates() public {
        Result memory r = _signedRun(address(a), _frames(address(a), rot, n1), ROT_PK);
        assertTrue(r.valid, r.why);
        _assertRotated(rot, n1);
    }

    function test_theEmergencyKeyRotatesToo() public {
        Result memory r = _signedRun(address(a), _frames(address(a), emg, n1), EMG_PK);
        assertTrue(r.valid, r.why);
        _assertRotated(emg, n1);
        assertEq(_keys(rot), 1);
    }

    function test_theNewKeyCanSignTheNextTransaction_theOldCannot() public {
        assertTrue(_signedRun(address(a), _frames(address(a), rot, n1), ROT_PK).valid);
        uint256 pk1 = _pkOf(1);
        address k = vm.addr(pk1);
        // n1 has no key: use a transaction that authorises k, signed by the emergency key, then k signs
        Frame[] memory f = _frames(address(a), emg, k);
        assertTrue(_signedRun(address(a), f, EMG_PK).valid);
        Result memory r = _signedRun(address(a), _frames(address(a), k, n2), pk1);
        assertTrue(r.valid, r.why);
        _assertRotated(k, n2);
        // the retired key cannot sign again
        Frame[] memory g = _sign(address(a), _frames(address(a), rot, n3), ROT_PK);
        _begin(address(a), g);
        model.setCurrent(1);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidRotation.selector, rot, n3));
        a.verifyFrame();
    }

    function test_theApprovalIsOfExecutionAndPayment() public {
        Frame[] memory f = _sign(address(a), _frames(address(a), rot, n1), ROT_PK);
        _begin(address(a), f);
        _callVerify(f, 1);
        assertEq(model.payer(), address(a));
        assertTrue(model.senderApproved());
        assertEq(model.approvals(), 1, "one approval");
    }

    function test_nullTargetOfTheRotationFrameIsTheSender() public {
        Frame[] memory f = _frames(address(a), rot, n1);
        f[2].target = address(0); // the null target: resolved to tx.sender, the account
        Result memory r = _signedRun(address(a), f, ROT_PK);
        assertTrue(r.valid, r.why);
        _assertRotated(rot, n1);
    }

    function test_moreGasThanTheMinimaIsAccepted() public {
        Frame[] memory f = _frames(address(a), rot, n1);
        f[2].executionGas = 10_000_000;
        f[2].stateGas = 10_000_000;
        Result memory r = _signedRun(address(a), f, ROT_PK);
        assertTrue(r.valid, r.why);
        _assertRotated(rot, n1);
    }

    function test_minimumRotationLimits() public view {
        (uint256 e, uint256 s) = a.minimumRotationLimits();
        assertEq(e, 100_000);
        assertEq(s, 97_920);
        assertEq(s, 64 * 1530, "STATE_BYTES_PER_STORAGE_SET * CPSB");
    }

    // ============================================================ layout: each rule, mutated alone

    function test_layout_verifyFrameIsFrame1() public {
        Frame[] memory f = _sign(address(a), _frames(address(a), rot, n1), ROT_PK);
        _begin(address(a), f);
        model.setCurrent(2);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(_layout(LeanBunkerFrameAccount.Layout.VerifyFrameIndex));
        a.verifyFrame();
        model.setCurrent(0);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(_layout(LeanBunkerFrameAccount.Layout.VerifyFrameIndex));
        a.verifyFrame();
    }

    /// A second PROOF frame puts the VERIFY frame at index 2: it is not frame 1.
    function test_layout_twoProofFramesAreRejected() public {
        Frame[] memory f = new Frame[](4);
        f[0] = _proof(rot);
        f[1] = _proof(emg);
        f[2] = _verify(address(a));
        f[3] = _rotation(address(a), rot, n1);
        f = _sign(address(a), f, ROT_PK);
        _begin(address(a), f);
        model.setCurrent(2);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(_layout(LeanBunkerFrameAccount.Layout.VerifyFrameIndex));
        a.verifyFrame();
    }

    function test_layout_frame1IsAVerifyFrame() public {
        // the same code, run as a DEFAULT frame at index 1: caller 0xaa too
        Frame[] memory f = _frames(address(a), rot, n1);
        f[1].mode = DEFAULT;
        f[1].flags = 0;
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.VerifyFrameMode);
    }

    function test_layout_frame0IsAProofFrame() public {
        Frame[] memory f = _frames(address(a), rot, n1);
        f[0].mode = DEFAULT;
        f[0].data = new bytes(64);
        f[0].target = address(0xdead);
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.ProofFrameMode);
    }

    function test_layout_frame2IsASenderFrame() public {
        Frame[] memory f = _frames(address(a), rot, n1);
        f[2].mode = DEFAULT;
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameMode);
        f[2].mode = VERIFY;
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameMode);
        f[2].mode = PROOF;
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameMode);
    }

    function test_layout_frame2TargetsTheAccount() public {
        Frame[] memory f = _frames(address(a), rot, n1);
        f[2].target = address(0xdead);
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameTarget);
        // another Bunker account (its own rotateFrame would not be the sender's)
        f[2].target = address(harness);
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameTarget);
    }

    function test_layout_frame2HasNoFlags() public {
        for (uint8 flags = 1; flags < 8; flags++) {
            Frame[] memory f = _frames(address(a), rot, n1);
            f[2].flags = flags;
            _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameFlags);
        }
    }

    function test_layout_frame2SendsNoValue() public {
        Frame[] memory f = _frames(address(a), rot, n1);
        f[2].value = 1;
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameValue);
    }

    function test_layout_frame2ExecutionGasMinimum() public {
        Frame[] memory f = _frames(address(a), rot, n1);
        f[2].executionGas = ROTATE_EXECUTION - 1;
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameExecutionGas);
        f[2].executionGas = 0;
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameExecutionGas);
        f[2].executionGas = ROTATE_EXECUTION;
        Result memory r = _signedRun(address(a), f, ROT_PK);
        assertTrue(r.valid, r.why);
        _assertRotated(rot, n1);
    }

    function test_layout_frame2StateGasMinimum() public {
        Frame[] memory f = _frames(address(a), rot, n1);
        f[2].stateGas = ROTATE_STATE - 1;
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameStateGas);
        f[2].stateGas = 0;
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameStateGas);
        f[2].stateGas = ROTATE_STATE;
        Result memory r = _signedRun(address(a), f, ROT_PK);
        assertTrue(r.valid, r.why);
        _assertRotated(rot, n1);
    }

    function test_layout_frame2DataIs68Bytes() public {
        bytes memory good = abi.encodeCall(LeanBunkerFrameAccount.rotateFrame, (rot, n1));
        assertEq(good.length, 68);
        uint256[5] memory lengths = [uint256(0), 4, 67, 69, 100];
        for (uint256 i = 0; i < lengths.length; i++) {
            Frame[] memory f = _frames(address(a), rot, n1);
            bytes memory d = new bytes(lengths[i]);
            for (uint256 j = 0; j < d.length && j < good.length; j++) {
                d[j] = good[j];
            }
            f[2].data = d;
            _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameDataLength);
        }
    }

    function test_layout_frame2IsARotateFrameCall() public {
        Frame[] memory f = _frames(address(a), rot, n1);
        // another function, with arguments of the same size
        f[2].data = abi.encodeCall(LeanBunkerAccount.retireKeys, (_list1(emg)));
        f[2].data = bytes.concat(bytes4(LeanBunkerAccount.addSignedHash.selector), bytes32(0), bytes32(0));
        assertEq(f[2].data.length, 68);
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameSelector);
        // the right selector, truncated to three bytes and padded
        f[2].data =
            bytes.concat(bytes3(LeanBunkerFrameAccount.rotateFrame.selector), bytes1(0x00), bytes32(0), bytes32(0));
        _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameSelector);
    }

    function test_layout_dirtyAddressWords() public {
        bytes4 sel = LeanBunkerFrameAccount.rotateFrame.selector;
        for (uint256 bit = 160; bit < 256; bit += 13) {
            Frame[] memory f = _frames(address(a), rot, n1);
            f[2].data = abi.encodePacked(sel, uint256(uint160(rot)) | (1 << bit), uint256(uint160(n1)));
            _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameSignerWord);
            f = _frames(address(a), rot, n1);
            f[2].data = abi.encodePacked(sel, uint256(uint160(rot)), uint256(uint160(n1)) | (1 << bit));
            _verifyRejects(f, LeanBunkerFrameAccount.Layout.RotationFrameNextWord);
        }
        // and the highest bit of an address is not a dirty one
        Frame[] memory g = _frames(address(a), rot, address(type(uint160).max));
        Result memory r = _signedRun(address(a), g, ROT_PK);
        assertTrue(r.valid, r.why);
    }

    function test_verify_onlyTheEntryPointCalls() public {
        Frame[] memory f = _sign(address(a), _frames(address(a), rot, n1), ROT_PK);
        _begin(address(a), f);
        model.setCurrent(1);
        vm.expectRevert(LeanBunkerFrameAccount.NotFrameEntryPoint.selector);
        a.verifyFrame();
        vm.prank(address(a));
        vm.expectRevert(LeanBunkerFrameAccount.NotFrameEntryPoint.selector);
        a.verifyFrame();
        vm.prank(address(ep));
        vm.expectRevert(LeanBunkerFrameAccount.NotFrameEntryPoint.selector);
        a.verifyFrame();
    }

    // ============================================================ the claim

    function test_claim_noProofForTheSigner() public {
        // frame 0 proves emg's key, the rotation names rot
        Frame[] memory f = _frames(address(a), rot, n1);
        f[0] = _proof(emg);
        _verifyReverts(f, EMG_PK, abi.encodeWithSelector(LeanBunkerFrameAccount.MissingClaim.selector, rot));
    }

    function test_claim_theSignatureOfAnotherKeyIsNoClaim_theTransactionIsInvalid() public {
        // the key of frame 0 is rot, the signature is emg's: the verifier rejects it
        Result memory r = _signedRun(address(a), _frames(address(a), rot, n1), EMG_PK);
        _assertInvalid(r, "a claim does not hold");
        _assertUntouched();
    }

    function test_claim_aSignatureOfAnotherTransactionIsNoClaim() public {
        Frame[] memory f1 = _sign(address(a), _frames(address(a), rot, n1), ROT_PK);
        // the same signature, in a transaction that rotates to n2
        Frame[] memory f2 = _frames(address(a), rot, n2);
        f2[0].data = f1[0].data;
        _assertInvalid(_run(address(a), f2), "a claim does not hold");
        _assertUntouched();
    }

    /// The hash covers every field of every frame: change any one after signing and the claim fails.
    function test_claim_everyFieldIsCommitted() public {
        for (uint256 field = 0; field < 8; field++) {
            Frame[] memory f =
                _sign(address(a), _frames(address(a), rot, n1, _app(_call(address(0xCAFE), 0, hex"01"))), ROT_PK);
            if (field == 0) f[3].data = hex"02";
            if (field == 1) f[3].target = address(0xCAFF);
            if (field == 2) f[3].value = 1;
            if (field == 3) f[3].executionGas += 1;
            if (field == 4) f[3].flags = 1;
            if (field == 5) f[2].executionGas += 1;
            if (field == 6) f[2].stateGas += 1;
            if (field == 7) f[1].executionGas += 1;
            _assertInvalid(_run(address(a), f), "a claim does not hold");
        }
        // an extra frame, and a frame less
        Frame[] memory g = _sign(address(a), _frames(address(a), rot, n1, _app(_call(address(0xCAFE), 0, ""))), ROT_PK);
        Frame[] memory h = new Frame[](3);
        (h[0], h[1], h[2]) = (g[0], g[1], g[2]);
        _assertInvalid(_run(address(a), h), "a claim does not hold");
        // another sender, as the same frames
        _assertInvalid(_run(address(0xBAD), g), "a claim does not hold");
        _assertUntouched();
    }

    function test_claim_theProofIsNotCommitted_onlyItsLength() public {
        // another encoding of the same signature does not exist for low s, but the proof's bytes are free: with the
        // same length the hash is the same, and the claim is what the proof proves
        Frame[] memory f = _frames(address(a), rot, n1);
        bytes32 h1 = _sigHash(address(a), f);
        f[0].data = abi.encodePacked(_slice(f[0].data, 0, 64), new bytes(64), uint8(1));
        assertEq(_sigHash(address(a), f), h1, "the proof's bytes are not in the hash");
        f[0].data = abi.encodePacked(f[0].data, uint8(1));
        assertTrue(_sigHash(address(a), f) != h1, "its length is");
    }

    function test_claim_aClaimOverAnotherMessage_isNotOneOnTheSignatureHash() public {
        // a valid proof of rot over a message that is not the signature hash: the claim holds, and is not this one
        Frame[] memory f = _frames(address(a), rot, n1);
        bytes32 other = keccak256("another message");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ROT_PK, other);
        f[0].data = abi.encodePacked(_word(rot), other, v - 27, r, s);
        // the transaction is valid (its claim holds), and the account rejects it
        Result memory res = _run(address(a), f);
        _assertInvalid(res, "a VERIFY frame failed or changed state");
        _assertUntouched();
        _begin(address(a), f);
        model.setCurrent(1);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerFrameAccount.MissingClaim.selector, rot));
        a.verifyFrame();
    }

    function test_claim_anExplicitMessageEqualToTheHashCannotBeSigned() public {
        // msg = the hash of the transaction that carries it is a fixed point of keccak: the driver's hash covers the
        // message, so no signer can have it signed. What a signer can do is sign the zero message: the sentinel.
        Frame[] memory f = _frames(address(a), rot, n1);
        assertEq(bytes32(_slice(f[0].data, 32, 64)), bytes32(0));
        assertTrue(_signedRun(address(a), f, ROT_PK).valid);
    }

    function test_claim_aClaimOfAnotherVerifierIsNoClaim() public {
        AcceptAllVerifier any = new AcceptAllVerifier();
        Frame[] memory f = _frames(address(a), rot, n1);
        f[0].target = address(any);
        // the verifier accepts any proof for any key and message; the account asks for its own
        _verifyReverts(f, ROT_PK, abi.encodeWithSelector(LeanBunkerFrameAccount.MissingClaim.selector, rot));
        // the protocol verifier given a claim of another key
        f = _frames(address(a), rot, n1);
        f[0] = _proof(address(0xBEEF1));
        _verifyReverts(f, ROT_PK, abi.encodeWithSelector(LeanBunkerFrameAccount.MissingClaim.selector, rot));
    }

    function test_claim_aStrangerThatSignedIsNotARotation() public {
        // the stranger's signature holds, the key is not one of the account's
        uint256 pk = _pkOf(99);
        address stranger = vm.addr(pk);
        Frame[] memory f = _frames(address(a), stranger, n1);
        _verifyReverts(f, pk, abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidRotation.selector, stranger, n1));
    }

    function test_claim_theZeroKeyIsNoKey() public {
        Frame[] memory f = _frames(address(a), address(0), n1);
        _assertInvalid(_signedRun(address(a), f, ROT_PK), "PROOF data");
    }

    // ============================================================ the rotation

    function test_rotation_theReplacementMustBeNeverUsed() public {
        Frame[] memory f = _frames(address(a), rot, emg); // active
        _verifyReverts(f, ROT_PK, abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidRotation.selector, rot, emg));
        f = _frames(address(a), rot, rot); // the signer itself
        _verifyReverts(f, ROT_PK, abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidRotation.selector, rot, rot));
        f = _frames(address(a), rot, address(0));
        _verifyReverts(
            f, ROT_PK, abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidRotation.selector, rot, address(0))
        );
        // retired
        assertTrue(_signedRun(address(a), _frames(address(a), rot, n1), ROT_PK).valid);
        f = _frames(address(a), emg, rot);
        _verifyReverts(f, EMG_PK, abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidRotation.selector, emg, rot));
    }

    function test_rotation_aRetiredSignerCannotRotate() public {
        assertTrue(_signedRun(address(a), _frames(address(a), rot, n1), ROT_PK).valid);
        Frame[] memory f = _frames(address(a), rot, n2);
        _verifyReverts(f, ROT_PK, abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidRotation.selector, rot, n2));
        // nor in a transaction: the account rejects it, and nothing changes
        _assertInvalid(_signedRun(address(a), f, ROT_PK), "a VERIFY frame failed or changed state");
        assertEq(_keys(n2), 0);
    }

    // ============================================================ rotateFrame on its own

    function _atFrame2() internal returns (Frame[] memory f) {
        f = _sign(address(a), _frames(address(a), rot, n1), ROT_PK);
        _begin(address(a), f);
        model.setCurrent(2);
    }

    function test_rotateFrame_works_asTheSenderInFrame2() public {
        _atFrame2();
        vm.prank(address(a));
        a.rotateFrame(rot, n1);
        _assertRotated(rot, n1);
    }

    function test_rotateFrame_onlyTheAccountItself() public {
        _atFrame2();
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.NotSelf.selector, address(this)));
        a.rotateFrame(rot, n1);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.NotSelf.selector, FRAME_ENTRY_POINT));
        a.rotateFrame(rot, n1);
        vm.prank(address(ep));
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.NotSelf.selector, address(ep)));
        a.rotateFrame(rot, n1);
        _assertUntouched();
    }

    function test_rotateFrame_onlyInFrame2() public {
        Frame[] memory f = _atFrame2();
        for (uint256 i = 0; i < f.length; i++) {
            if (i == 2) continue;
            model.setCurrent(i);
            vm.prank(address(a));
            vm.expectRevert(_layout(LeanBunkerFrameAccount.Layout.RotationFrameIndex));
            a.rotateFrame(rot, n1);
        }
        _assertUntouched();
    }

    function test_rotateFrame_theAccountMustBeTheSender() public {
        // the account is called by itself, and is not the sender of the transaction (a call from another contract
        // that the account made, for example)
        Frame[] memory f = _frames(address(a), rot, n1);
        f = _sign(address(a), f, ROT_PK);
        _begin(address(0xBAD), f); // sender 0xBAD, the claims of the proof
        // the claims are keyed by the verifier, the key and the message: with sigHash of this sender they differ
        model.setCurrent(2);
        vm.prank(address(a));
        vm.expectRevert(_layout(LeanBunkerFrameAccount.Layout.NotSender));
        a.rotateFrame(rot, n1);
        _assertUntouched();
    }

    function test_rotateFrame_theSignerMustHaveSigned() public {
        _atFrame2();
        vm.prank(address(a));
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerFrameAccount.MissingClaim.selector, emg));
        a.rotateFrame(emg, n1); // emg did not sign
        _assertUntouched();
    }

    function test_rotateFrame_theRotationMustBeValid() public {
        _atFrame2();
        vm.prank(address(a));
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidRotation.selector, rot, emg));
        a.rotateFrame(rot, emg);
        vm.prank(address(a));
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidRotation.selector, rot, address(0)));
        a.rotateFrame(rot, address(0));
    }

    /// The signer signed a rotation to n1; in the frame the arguments are another's. The claim covers the signer, the
    /// hash covers the frame: with the frame as signed the arguments are the signed ones (see the README), and here
    /// the invocation names a replacement the transaction does not: the function does not read the frame's data, and
    /// that is safe only because `verifyFrame` pinned it. This test records what the function itself does.
    function test_rotateFrame_doesNotReadTheFramesData() public {
        _atFrame2();
        vm.prank(address(a));
        a.rotateFrame(rot, n2); // frame 2's data says n1
        _assertRotated(rot, n2);
    }

    function test_rotateFrame_haltsOutsideAFrameTransaction() public {
        // the model answers as the protocol does: the instruction halts
        vm.prank(address(a));
        vm.expectRevert(abi.encodeWithSelector(BunkerFrameModel.Halt.selector, "not a frame transaction"));
        a.rotateFrame(rot, n1);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(BunkerFrameModel.Halt.selector, "not a frame transaction"));
        a.verifyFrame();
    }

    // ============================================================ persistence

    function _rotatedAfter(Frame[] memory app, uint8[] memory expectedStatus) internal returns (Result memory r) {
        r = _signedRun(address(a), _frames(address(a), rot, n1, app), ROT_PK);
        assertTrue(r.valid, r.why);
        _assertRotated(rot, n1);
        for (uint256 i = 0; i < expectedStatus.length; i++) {
            assertEq(r.status[3 + i], expectedStatus[i], "status of an application frame");
        }
    }

    function _status(uint8 x) internal pure returns (uint8[] memory s) {
        s = new uint8[](1);
        s[0] = x;
    }

    function test_persistence_applicationRevert() public {
        Reverter rv = new Reverter();
        _rotatedAfter(_app(_call(address(rv), 0, hex"")), _status(0));
    }

    function test_persistence_applicationOutOfGas() public {
        Burner b = new Burner();
        Frame memory c = _call(address(b), 0, "");
        c.executionGas = 50_000;
        _rotatedAfter(_app(c), _status(0));
    }

    function test_persistence_applicationCallsTheAccountAndFails() public {
        // a call to the account that reverts: not authorised to retire keys at all (caller is the account: it is)
        Frame memory c = _call(address(a), 0, abi.encodeCall(LeanBunkerAccount.addKeys, (_list1(rot)))); // rot is retired: reverts
        _rotatedAfter(_app(c), _status(0));
    }

    function test_persistence_failedAtomicBatch() public {
        Reverter rv = new Reverter();
        Frame memory first = _call(address(a), 0, abi.encodeCall(LeanBunkerAccount.addKeys, (_list1(n2))));
        first.flags = ATOMIC;
        first.stateGas = 200_000;
        Frame memory second = _call(address(rv), 0, "");
        Frame[] memory app = _app(first, second);
        Result memory r = _signedRun(address(a), _frames(address(a), rot, n1, app), ROT_PK);
        assertTrue(r.valid, r.why);
        _assertRotated(rot, n1);
        assertEq(_keys(n2), 0, "the batch was undone: n2 was not added");
        assertEq(r.status[3], 1, "the first frame succeeded, and was undone with the batch");
        assertEq(r.status[4], 0);
        assertEq(r.stateGas[3], 0, "its state gas with it");
    }

    function test_persistence_successfulAtomicBatch() public {
        Frame memory first = _call(address(a), 0, abi.encodeCall(LeanBunkerAccount.addKeys, (_list1(n2))));
        first.flags = ATOMIC;
        first.stateGas = 200_000;
        Frame memory second = _call(address(0xCAFE), 1, "");
        Result memory r = _signedRun(address(a), _frames(address(a), rot, n1, _app(first, second)), ROT_PK);
        assertTrue(r.valid, r.why);
        _assertRotated(rot, n1);
        assertEq(_keys(n2), 1, "the batch committed");
        assertEq(r.stateGas[3], 97_920);
    }

    function test_persistence_applicationStateGasHalt() public {
        // the application frame creates a slot with no state gas: it halts, and the rotation stays
        Frame memory c = _call(address(a), 0, abi.encodeCall(LeanBunkerAccount.addKeys, (_list1(n2))));
        Result memory r = _signedRun(address(a), _frames(address(a), rot, n1, _app(c)), ROT_PK);
        assertTrue(r.valid, r.why);
        _assertRotated(rot, n1);
        assertEq(_keys(n2), 0);
        assertEq(r.status[3], 0);
    }

    function test_persistence_theApplicationRetiresTheNewKey() public {
        // it may: the account's own rule, and the next signer is then none: wallets must not (README)
        Frame memory c = _call(address(a), 0, abi.encodeCall(LeanBunkerAccount.retireKeys, (_list1(n1))));
        Result memory r = _signedRun(address(a), _frames(address(a), rot, n1, _app(c)), ROT_PK);
        assertTrue(r.valid, r.why);
        assertEq(_keys(rot), 2);
        assertEq(_keys(n1), 2);
    }

    // ============================================================ later frames cannot verify or rotate again

    function test_later_aFrameThatCallsVerifyFrameInvalidatesTheTransaction() public {
        Frame memory v = _verify(address(a)); // a second VERIFY frame
        Result memory r = _signedRun(address(a), _frames(address(a), rot, n1, _app(v)), ROT_PK);
        _assertInvalid(r, "a VERIFY frame failed or changed state");
        _assertUntouched();
    }

    function test_later_aDefaultFrameThatCallsVerifyFrameFails() public {
        // caller 0xaa, index 3: rejected, and the frame fails without invalidating the transaction
        Frame memory d =
            Frame(DEFAULT, 0, address(a), APP_GAS, 0, 0, abi.encodeCall(LeanBunkerFrameAccount.verifyFrame, ()));
        Result memory r = _signedRun(address(a), _frames(address(a), rot, n1, _app(d)), ROT_PK);
        assertTrue(r.valid, r.why);
        assertEq(r.status[3], 0);
        _assertRotated(rot, n1);
        assertEq(model.approvals(), 1);
    }

    function test_later_aSenderFrameThatRotatesAgainFails() public {
        // the account calls itself at index 3: not frame 2. rot is retired, emg did not sign
        Frame memory again = _call(address(a), 0, abi.encodeCall(LeanBunkerFrameAccount.rotateFrame, (rot, n2)));
        Frame memory byEmg = _call(address(a), 0, abi.encodeCall(LeanBunkerFrameAccount.rotateFrame, (emg, n2)));
        Result memory r = _signedRun(address(a), _frames(address(a), rot, n1, _app(again, byEmg)), ROT_PK);
        assertTrue(r.valid, r.why);
        assertEq(r.status[3], 0);
        assertEq(r.status[4], 0);
        _assertRotated(rot, n1);
        assertEq(_keys(emg), 1);
        assertEq(_keys(n2), 0);
    }

    function test_later_aNestedCallOfTheAccountThatRotatesAgainFails() public {
        // an application contract makes the account (the sender) call rotateFrame through executeBatch: index 3
        Frame memory c = _call(
            address(a),
            0,
            abi.encodeCall(
                BaseAccount.execute, (address(a), 0, abi.encodeCall(LeanBunkerFrameAccount.rotateFrame, (rot, n2)))
            )
        );
        Result memory r = _signedRun(address(a), _frames(address(a), rot, n1, _app(c)), ROT_PK);
        assertTrue(r.valid, r.why);
        assertEq(r.status[3], 0);
        assertEq(_keys(n2), 0);
    }

    // ============================================================ ERC-4337 and frame transactions share the keys

    function test_shared_aKeyRetiredByAFrameTransactionCannotSignAUserOperation() public {
        assertTrue(_signedRun(address(a), _frames(address(a), rot, n1), ROT_PK).valid);
        PackedUserOperation memory op = _rotOp(a, ROT_PK, n2, address(0xCAFE), 0, "");
        assertEq(_validate(a, op), SIG_VALIDATION_FAILED, "retired by the frame transaction");
        _assertRotatedOnly();
    }

    function _assertRotatedOnly() internal view {
        assertEq(_keys(n2), 0);
    }

    function test_shared_aKeyRetiredByAUserOperationCannotSignAFrameTransaction() public {
        _rotate(a, ROT_PK, n1);
        assertEq(_keys(rot), 2);
        Frame[] memory f = _frames(address(a), rot, n2);
        _verifyReverts(f, ROT_PK, abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidRotation.selector, rot, n2));
    }

    function test_shared_aKeyAuthorisedByAFrameTransactionSignsAUserOperation() public {
        uint256 pk = _pkOf(7);
        address k = vm.addr(pk);
        assertTrue(_signedRun(address(a), _frames(address(a), rot, k), ROT_PK).valid);
        _rotate(a, pk, n2);
        assertEq(_keys(k), 2);
        assertEq(_keys(n2), 1);
    }

    function test_shared_aKeyAuthorisedByAUserOperationSignsAFrameTransaction() public {
        uint256 pk = _pkOf(8);
        address k = vm.addr(pk);
        _rotate(a, ROT_PK, k);
        Result memory r = _signedRun(address(a), _frames(address(a), k, n2), pk);
        assertTrue(r.valid, r.why);
        _assertRotated(k, n2);
    }

    function test_shared_theSameKeyStateIsEverywhere() public {
        // both ways, interleaved: a, then b, then a
        assertTrue(_signedRun(address(a), _frames(address(a), rot, n1), ROT_PK).valid);
        _rotate(a, EMG_PK, n2);
        assertEq(_keys(rot), 2);
        assertEq(_keys(emg), 2);
        assertEq(_keys(n1), 1);
        assertEq(_keys(n2), 1);
    }

    function test_shared_aUserOperationCannotCallRotateFrame() public {
        // a user operation that calls rotateFrame on the account: it halts (the model: the instruction is not in a
        // frame transaction), and the execution reverts; the rotation of the operation itself is validation's
        PackedUserOperation memory op =
            _rotOp(a, ROT_PK, n1, address(a), 0, abi.encodeCall(LeanBunkerFrameAccount.rotateFrame, (emg, n2)));
        vm.recordLogs();
        _handle(op);
        (bool ok,) = _lastSuccess();
        assertFalse(ok, "the execution reverted");
        assertEq(_keys(rot), 2, "validation rotated, as always");
        assertEq(_keys(n1), 1);
        assertEq(_keys(emg), 1, "and nothing else");
        assertEq(_keys(n2), 0);
    }

    function test_shared_aUserOperationCannotCallVerifyFrame() public {
        PackedUserOperation memory op =
            _rotOp(a, ROT_PK, n1, address(a), 0, abi.encodeCall(LeanBunkerFrameAccount.verifyFrame, ()));
        vm.recordLogs();
        _handle(op);
        (bool ok,) = _lastSuccess();
        assertFalse(ok);
        assertEq(_keys(n1), 1);
    }

    // ============================================================ no storage, and every function of the parent

    function test_theCombinedAccountHasTheStorageOfTheParent() public {
        // the only slots a frame transaction writes in the account are keys[rot] and keys[n1], of the namespace of
        // the parent; nothing of the proxy, nothing new
        vm.record();
        assertTrue(_signedRun(address(a), _frames(address(a), rot, n1), ROT_PK).valid);
        (, bytes32[] memory writes) = vm.accesses(address(a));
        bytes32 base = 0x0f2bcd2587afdbd855ad533b9b25471ecbec1fcf7a330f019d0cc94645445f00;
        assertGt(writes.length, 0);
        for (uint256 i = 0; i < writes.length; i++) {
            bool known = writes[i] == keccak256(abi.encode(rot, base)) || writes[i] == keccak256(abi.encode(n1, base));
            assertTrue(known, "a slot outside keys[rot], keys[n1]");
        }
    }
}
