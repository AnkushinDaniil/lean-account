// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {BunkerSetup} from "../../utils/BunkerSetup.sol";
import {LeanBunkerAccount} from "../../../src/LeanBunkerAccount.sol";
import {LeanBunkerFrameAccount} from "../../../src/frame/LeanBunkerFrameAccount.sol";
import {Secp256k1VerifierModel} from "../../frame/FrameModel.sol";
import {BunkerFrameModel, LeanBunkerFrameAccountHarness, Frame} from "./BunkerFrameModel.sol";

/// What the tests of frame transactions of a Bunker account share. No client has the text of EIP-8141 (ethereum/EIPs
/// 7dbd3287) these are written against, so a transaction is run by this contract, as far as the protocol is
/// modelled (see `_run`), and the account is the real code with its instructions answered by a BunkerFrameModel.
/// The PROOF frames call the verifier model that upstream's tests use (test/frame/FrameModel.sol, unchanged).
///
/// What is modelled, and what is not:
///   modelled   the order of the frames and their callers (0xaa, the sender); a VERIFY frame as a static call that
///              approves; the validity of the transaction (a failed claim, a failed VERIFY frame, no payer, the
///              static constraints of the frames); the failure of a frame (revert, out of gas, state gas) and the
///              unrolling of an atomic batch; a signature hash that commits to every field of every frame.
///   not        gas as the protocol charges it (the execution gas of a frame is Foundry's, at Cancun prices),
///              the nonce, payment, transient storage, access sets, the mempool.
/// The state gas of a frame is counted here from the storage it creates (a slot that was empty and is not: 97,920),
/// which is what EIP-8037 charges for it; a frame that creates more than its limit halts, and is undone.
abstract contract BunkerFrameSetup is BunkerSetup {
    address constant SECP256K1_VERIFIER = address(0x81a1);
    address constant FRAME_ENTRY_POINT = address(0xaa);
    uint8 constant DEFAULT = 0;
    uint8 constant VERIFY = 1;
    uint8 constant SENDER = 2;
    uint8 constant PROOF = 3;
    uint8 constant ATOMIC = 4;
    uint256 constant STATE_GAS_PER_SLOT = 97_920; // 64 bytes * CPSB 1530, EIP-8037
    uint256 constant ROTATE_EXECUTION = 100_000;
    uint256 constant ROTATE_STATE = 97_920;
    uint256 constant MAX_FRAMES = 64;
    uint256 constant PROOF_GAS = 3_000;
    uint256 constant VERIFY_GAS = 500_000;
    uint256 constant APP_GAS = 1_000_000;

    BunkerFrameModel model;
    /// The implementation of every account of these tests: the real code, its instructions answered by the model.
    LeanBunkerFrameAccountHarness harness;
    /// The real contract, whose instructions run in the helper (they halt outside a frame transaction).
    LeanBunkerFrameAccount realImpl;

    function setUp() public virtual override {
        model = new BunkerFrameModel();
        vm.etch(SECP256K1_VERIFIER, address(new Secp256k1VerifierModel()).code);
        super.setUp();
        harness = LeanBunkerFrameAccountHarness(payable(address(impl)));
        realImpl = new LeanBunkerFrameAccount(IEntryPoint(address(ep)), SECP256K1_VERIFIER);
    }

    function _newImpl() internal virtual override returns (LeanBunkerAccount) {
        return new LeanBunkerFrameAccountHarness(IEntryPoint(address(ep)), SECP256K1_VERIFIER, model);
    }

    function _frameAccount() internal returns (LeanBunkerFrameAccount a) {
        a = LeanBunkerFrameAccount(payable(address(_newAccount())));
    }

    // ------------------------------------------------------------------------------------------ frames

    function _proof(address signer) internal pure returns (Frame memory) {
        return Frame(
            PROOF, 0, SECP256K1_VERIFIER, PROOF_GAS, 0, 0, abi.encodePacked(_word(signer), bytes32(0), new bytes(65))
        );
    }

    function _verify(address account) internal pure returns (Frame memory) {
        return Frame(VERIFY, 3, account, VERIFY_GAS, 0, 0, abi.encodeCall(LeanBunkerFrameAccount.verifyFrame, ()));
    }

    function _rotation(address account, address signer, address next) internal pure returns (Frame memory) {
        return Frame(
            SENDER,
            0,
            account,
            ROTATE_EXECUTION,
            ROTATE_STATE,
            0,
            abi.encodeCall(LeanBunkerFrameAccount.rotateFrame, (signer, next))
        );
    }

    /// A SENDER frame: a call as the account.
    function _call(address target, uint256 value, bytes memory data) internal pure returns (Frame memory) {
        return Frame(SENDER, 0, target, APP_GAS, 0, value, data);
    }

    /// The frames of a transaction of `account` that `signer` signs and rotates to `next`, then `app`.
    function _frames(address account, address signer, address next, Frame[] memory app)
        internal
        pure
        returns (Frame[] memory f)
    {
        f = new Frame[](3 + app.length);
        f[0] = _proof(signer);
        f[1] = _verify(account);
        f[2] = _rotation(account, signer, next);
        for (uint256 i = 0; i < app.length; i++) {
            f[3 + i] = app[i];
        }
    }

    function _frames(address account, address signer, address next) internal pure returns (Frame[] memory) {
        return _frames(account, signer, next, new Frame[](0));
    }

    function _app(Frame memory a) internal pure returns (Frame[] memory f) {
        f = new Frame[](1);
        f[0] = a;
    }

    function _app(Frame memory a, Frame memory b) internal pure returns (Frame[] memory f) {
        f = new Frame[](2);
        (f[0], f[1]) = (a, b);
    }

    function _word(address a) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(a)));
    }

    // ------------------------------------------------------------------------------------------ the signature hash

    /// The canonical signature hash, as far as it matters here: a hash of the chain, the sender and every field of
    /// every frame, where a PROOF frame is its claim and the length of its proof: the proof is not covered, as in
    /// EIP-8141, so the signature can be in the transaction it signs.
    function _sigHash(address sender, Frame[] memory frames) internal view returns (bytes32) {
        bytes memory encoded = abi.encode(block.chainid, sender, frames.length);
        for (uint256 i = 0; i < frames.length; i++) {
            Frame memory f = frames[i];
            bytes memory data = f.data;
            if (f.mode == PROOF && data.length >= 64) {
                bytes memory claim = new bytes(64);
                for (uint256 j = 0; j < 64 && j < data.length; j++) {
                    claim[j] = data[j];
                }
                data = abi.encodePacked(claim, f.data.length - 64);
            }
            encoded = abi.encodePacked(
                encoded, abi.encode(f.mode, f.flags, f.target, f.executionGas, f.stateGas, f.value, data)
            );
        }
        return keccak256(encoded);
    }

    /// The proof of frame 0: `v || r || s` of `pk` over the signature hash of the frames, with v 0 or 1. The key
    /// of the frame stays as it is.
    function _sign(address sender, Frame[] memory frames, uint256 pk) internal view returns (Frame[] memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, _sigHash(sender, frames));
        bytes memory data = frames[0].data;
        frames[0].data = abi.encodePacked(_slice(data, 0, 64), v - 27, r, s);
        return frames;
    }

    function _slice(bytes memory data, uint256 from, uint256 to) internal pure returns (bytes memory out) {
        out = new bytes(to - from);
        for (uint256 i = 0; i < out.length; i++) {
            out[i] = data[from + i];
        }
    }

    // ------------------------------------------------------------------------------------------ the transaction

    struct Result {
        bool valid;
        string why; // why it is invalid
        uint8[] status; // of each frame: 0 failed or halted, 1 succeeded, 2 skipped by a failed batch
        uint256[] stateGas; // counted as above, of each frame that ran (zero for a failed one)
        uint256[] executionGas; // Foundry's
        address payer;
    }

    /// Signs the frames with `pk` and runs the transaction.
    function _signedRun(address sender, Frame[] memory frames, uint256 pk) internal returns (Result memory) {
        return _run(sender, _sign(sender, frames, pk));
    }

    /// Runs a transaction of `sender`: the validity rules, the PROOF frames, then the other frames in order. An
    /// invalid transaction changes nothing.
    function _run(address sender, Frame[] memory frames) internal returns (Result memory r) {
        uint256 start = vm.snapshotState();
        r.status = new uint8[](frames.length);
        r.stateGas = new uint256[](frames.length);
        r.executionGas = new uint256[](frames.length);
        bytes32 sigHash = _sigHash(sender, frames);
        string memory why = _staticallyInvalid(sender, frames);
        if (bytes(why).length == 0) {
            model.begin(sender, sigHash, frames);
            why = _execute(sender, frames, sigHash, r);
            r.payer = model.payer();
            model.end();
        }
        if (bytes(why).length != 0) {
            r.why = why;
            vm.revertToState(start);
        } else {
            r.valid = true;
        }
    }

    function _staticallyInvalid(address, Frame[] memory frames) internal pure returns (string memory) {
        if (frames.length == 0 || frames.length > MAX_FRAMES) return "frame count";
        for (uint256 i = 0; i < frames.length; i++) {
            Frame memory f = frames[i];
            if (f.mode > PROOF) return "mode";
            if (f.mode != SENDER && f.value != 0) return "value outside SENDER";
            if (f.mode == PROOF) {
                if (i != 0 && frames[i - 1].mode != PROOF) return "PROOF frame after another mode";
                if (f.flags != 0 || f.stateGas != 0) return "PROOF flags or state gas";
                if (f.data.length < 64 || bytes32(_slice(f.data, 0, 32)) == bytes32(0)) return "PROOF data";
            } else if (f.flags & ~uint8(7) != 0) {
                return "reserved flags";
            }
            if (f.flags & 2 != 0 && f.target != address(0)) {
                // approval of execution: the target is null or the sender; checked with the sender below
            }
            if (f.flags & ATOMIC != 0) {
                if (f.mode == VERIFY) return "atomic VERIFY";
                if (i + 1 >= frames.length) return "atomic batch with nothing after it";
                if (frames[i + 1].mode == VERIFY) return "VERIFY in a batch";
            }
            if (f.flags & ATOMIC != 0 || (i > 0 && frames[i - 1].flags & ATOMIC != 0)) {
                if (f.flags & 3 != 0) return "approval in a batch";
            }
        }
        return "";
    }

    function _execute(address sender, Frame[] memory frames, bytes32 sigHash, Result memory r)
        private
        returns (string memory)
    {
        uint256 i = 0;
        // the PROOF frames: every claim holds, or the transaction is invalid
        for (; i < frames.length && frames[i].mode == PROOF; i++) {
            Frame memory p = frames[i];
            bytes32 key = bytes32(_slice(p.data, 0, 32));
            bytes32 message = bytes32(_slice(p.data, 32, 64));
            if (message == 0) message = sigHash;
            if (p.target.code.length == 0) return "a PROOF frame needs a verifier";
            (bool holds,) = p.target.staticcall(abi.encodePacked(key, message, _slice(p.data, 64, p.data.length)));
            if (!holds) return "a claim does not hold";
            model.addClaim(p.target, key, message);
            r.status[i] = 1;
            r.executionGas[i] = p.executionGas; // the full limit
        }
        uint256 batchStart = type(uint256).max; // the snapshot of the batch that is open
        uint256 skipUntil = 0;
        for (; i < frames.length; i++) {
            Frame memory f = frames[i];
            if (skipUntil != 0) {
                r.status[i] = 2;
                if (f.flags & ATOMIC == 0) skipUntil = 0; // the batch ends with a frame without the flag
                continue;
            }
            if (f.flags & ATOMIC != 0 && batchStart == type(uint256).max) batchStart = vm.snapshotState();
            model.setCurrent(i);
            bool ok;
            uint256 gasBefore = gasleft();
            if (f.mode == VERIFY) {
                (ok,) = _verifyFrame(sender, f);
                if (!ok) return "a VERIFY frame failed or changed state";
            } else {
                if (f.mode == SENDER && !model.senderApproved()) return "a SENDER frame before the approval";
                ok = _callFrame(sender, f, r, i);
            }
            r.executionGas[i] = gasBefore - gasleft();
            r.status[i] = ok ? 1 : 0;
            if (!ok) r.stateGas[i] = 0;
            if (!ok && batchStart != type(uint256).max) {
                // a failed frame of a batch: the batch is undone (its frames keep their status, and use no state
                // gas), and the frames after the failed one are skipped
                vm.revertToState(batchStart);
                for (uint256 j = _batchBegin(frames, i); j <= i; j++) {
                    r.stateGas[j] = 0;
                }
                batchStart = type(uint256).max;
                if (f.flags & ATOMIC != 0) skipUntil = 1;
            } else if (batchStart != type(uint256).max && f.flags & ATOMIC == 0) {
                batchStart = type(uint256).max; // the batch ended well
            }
        }
        if (model.payer() == address(0)) return "no payer";
        return "";
    }

    function _batchBegin(Frame[] memory frames, uint256 i) private pure returns (uint256 j) {
        j = i;
        while (j > 0 && frames[j - 1].flags & ATOMIC != 0) j--;
    }

    /// A VERIFY frame: a static call by 0xaa that may only approve. In the protocol the call is a STATICCALL; here it
    /// is a call whose effects are inspected, which forbids anything but the model's own storage.
    function _verifyFrame(address sender, Frame memory f) private returns (bool ok, string memory) {
        vm.startStateDiffRecording();
        vm.recordLogs();
        vm.prank(FRAME_ENTRY_POINT);
        (ok,) = _resolved(sender, f).call{gas: f.executionGas}(f.data);
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();
        if (vm.getRecordedLogs().length != 0) return (false, "log");
        for (uint256 j = 0; j < accesses.length; j++) {
            if (accesses[j].reverted) continue;
            if (accesses[j].kind == VmSafe.AccountAccessKind.Create || accesses[j].value != 0) {
                return (false, "static");
            }
            for (uint256 k = 0; k < accesses[j].storageAccesses.length; k++) {
                Vm.StorageAccess memory s = accesses[j].storageAccesses[k];
                if (s.isWrite && !s.reverted && s.account != address(model)) return (false, "storage write");
            }
        }
        if (ok && model.payer() == address(0)) return (false, "a VERIFY frame that does not approve");
    }

    function _resolved(address sender, Frame memory f) private pure returns (address) {
        return f.target == address(0) ? sender : f.target;
    }

    /// A DEFAULT or SENDER frame. State gas is counted from the storage the frame creates; more than its limit halts it.
    function _callFrame(address sender, Frame memory f, Result memory r, uint256 index) private returns (bool ok) {
        uint256 snapshot = vm.snapshotState();
        vm.startStateDiffRecording();
        vm.prank(f.mode == SENDER ? sender : FRAME_ENTRY_POINT);
        (ok,) = _resolved(sender, f).call{value: f.value, gas: f.executionGas}(f.data);
        Vm.AccountAccess[] memory accesses = vm.stopAndReturnStateDiff();
        if (!ok) return false;
        uint256 created;
        for (uint256 j = 0; j < accesses.length; j++) {
            for (uint256 k = 0; k < accesses[j].storageAccesses.length; k++) {
                Vm.StorageAccess memory s = accesses[j].storageAccesses[k];
                if (s.isWrite && !s.reverted && s.previousValue == 0 && s.newValue != 0) created++;
            }
        }
        if (created * STATE_GAS_PER_SLOT > f.stateGas) {
            vm.revertToState(snapshot); // halted: out of state gas
            return false;
        }
        r.stateGas[index] = created * STATE_GAS_PER_SLOT;
    }

    // ------------------------------------------------------------------------------------------ one frame at a time

    /// Begins the transaction in the model with the claims of its PROOF frames that hold (a claim that does not hold
    /// makes a transaction invalid, and is not here), so that one frame can be run on its own.
    function _begin(address sender, Frame[] memory frames) internal {
        bytes32 sigHash = _sigHash(sender, frames);
        model.begin(sender, sigHash, frames);
        for (uint256 i = 0; i < frames.length && frames[i].mode == PROOF; i++) {
            Frame memory p = frames[i];
            bytes32 key = bytes32(_slice(p.data, 0, 32));
            bytes32 message = bytes32(_slice(p.data, 32, 64));
            if (message == 0) message = sigHash;
            (bool holds,) = p.target.staticcall(abi.encodePacked(key, message, _slice(p.data, 64, p.data.length)));
            if (holds) model.addClaim(p.target, key, message);
        }
    }

    /// The VERIFY frame at `index` of a signed transaction, called by 0xaa as the protocol calls it. The effect of its
    /// APPROVE is in the model.
    function _callVerify(Frame[] memory frames, uint256 index) internal {
        model.setCurrent(index);
        vm.prank(FRAME_ENTRY_POINT);
        (bool ok, bytes memory out) = frames[index].target.call(frames[index].data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(out, 32), mload(out))
            }
        }
    }

    // ------------------------------------------------------------------------------------------ expectations

    function _assertInvalid(Result memory r, string memory why) internal pure {
        require(!r.valid, "the transaction is valid");
        require(keccak256(bytes(r.why)) == keccak256(bytes(why)), string.concat("invalid because: ", r.why));
    }
}
