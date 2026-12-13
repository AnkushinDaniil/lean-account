// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanBunkerAccount} from "../LeanBunkerAccount.sol";
import {BunkerFrameCode} from "./BunkerFrameCode.sol";

/// @title LeanBunkerFrameAccount
/// @notice LeanBunkerAccount, and what comes after ERC-4337: frame transactions (EIP-8141) validated by the same
///         rotating keys. It inherits every function of LeanBunkerAccount, adds no storage and takes nothing away:
///         a Bunker account becomes one of these by `upgradeToAndCall` (and back), and keeps its address, its key
///         states and its registered hashes. A key retired by a frame transaction is retired for user operations
///         and the other way round: there is one set of key states.
///
///         Bunker Mode is the same rule as in a user operation: authentication exposes the key that signs, so
///         authentication must retire it, and authorise its replacement, in the transaction that exposes it.
///         A user operation does that in validation (`rotateAndExecute`). A frame transaction has this layout, and
///         no other validates:
///
///             0  PROOF    target SECP256K1_VERIFIER, flags 0, data = key || 0 || v || r || s: the signer's
///                         signature, checked by the protocol before any other frame runs. The key is the signer's
///                         address in a word, and the message is zero, which stands for the transaction's signature
///                         hash: the signature is over that hash, which covers every frame.
///             1  VERIFY   target the account, flags 3, data `verifyFrame()`: approves execution and payment.
///             2  SENDER   target the account, flags 0, value 0, data `rotateFrame(signer, next)`: the rotation.
///             3+ any      the calls of the transaction, as the account (SENDER) or not (DEFAULT). Not limited here.
///
///         `verifyFrame` approves only if frame 2 is exactly that rotation, its signer is the one that signed, the
///         rotation is valid, and the frame has the gas it needs. Nothing between the approval and the rotation can
///         change state, and nothing after can undo it: see the README for the argument, and its conditions.
///
/// @dev    Written against ethereum/EIPs master 7dbd3287 (2026-12-10), for EIP-8141 (a draft), and run on no client at
///         that revision. The tests in this repository run the contract with its instructions answered by a model of
///         the transaction (test/bunker/frame), and run the code of the helper below instruction by instruction. It
///         has also been run, outside this repository, on one client, fevm, which implements EIP-8141 at 4ac9c0fd,
///         a revision later than the one above (see the README: what it showed, and what it did not).
///
///         Solidity cannot emit those instructions. They are in yul/BunkerFrameHelper.yul, one per call, which this
///         contract deploys once and reaches by DELEGATECALL, so that ADDRESS is the account. Outside a frame
///         transaction they halt: `verifyFrame` and `rotateFrame` revert, and nothing else depends on them.
contract LeanBunkerFrameAccount is LeanBunkerAccount {
    /// @dev `ENTRY_POINT` of EIP-8141: the caller of a VERIFY or DEFAULT frame.
    address internal constant FRAME_ENTRY_POINT = address(0xaa);

    uint256 internal constant MODE_VERIFY = 1;
    uint256 internal constant MODE_SENDER = 2;
    uint256 internal constant MODE_PROOF = 3;
    uint256 internal constant APPROVE_EXECUTION_AND_PAYMENT = 3;

    uint256 internal constant PROOF_FRAME = 0;
    uint256 internal constant VERIFY_FRAME = 1;
    uint256 internal constant ROTATION_FRAME = 2;

    uint256 internal constant TXPARAM_SENDER = 0x02;
    uint256 internal constant TXPARAM_SIG_HASH = 0x08;
    uint256 internal constant TXPARAM_CURRENT_FRAME_INDEX = 0x0A;
    uint256 internal constant FRAMEPARAM_RESOLVED_TARGET = 0x00;
    uint256 internal constant FRAMEPARAM_EXECUTION_GAS_LIMIT = 0x01;
    uint256 internal constant FRAMEPARAM_MODE = 0x02;
    uint256 internal constant FRAMEPARAM_FLAGS = 0x03;
    uint256 internal constant FRAMEPARAM_DATA_LENGTH = 0x04;
    uint256 internal constant FRAMEPARAM_VALUE = 0x08;
    uint256 internal constant FRAMEPARAM_STATE_GAS_LIMIT = 0x09;

    /// @notice The execution gas the rotation frame must be given. Provisional: the README derives it, and what it
    ///         must cover, from EIP-8141, EIP-8037 and EIP-8038 as of 7dbd3287. No more than the rotation needs
    ///         is used: what is left of the frame's gas is not charged.
    uint256 internal constant ROTATE_EXECUTION_GAS = 100_000;
    /// @notice The state gas the rotation frame must be given: one new storage slot, `keys[next]`
    ///         (STATE_BYTES_PER_STORAGE_SET 64 * CPSB 1530, EIP-8037). Retiring the signer rewrites a slot that
    ///         is not empty, which costs none.
    uint256 internal constant ROTATE_STATE_GAS = 97_920;
    /// @dev selector, signer, next.
    uint256 internal constant ROTATE_DATA_LENGTH = 4 + 32 + 32;

    /// @notice The protocol's secp256k1 verifier (`SECP256K1_VERIFIER` of EIP-8141, `0x81a1` there, a provisional
    ///         assignment), whose key is an address in a word and whose proof is `v || r || s`, v being 0 or 1.
    ///         A trust assumption of the deployment: a claim of another contract proves nothing.
    address public immutable secp256k1Verifier;

    /// @notice yul/BunkerFrameHelper.yul, deployed with this contract. It is never another address: code reached by
    ///         DELEGATECALL acts as the account.
    address public immutable frameHelper;

    /// @notice The transaction does not have the layout above. `check` says which rule it breaks.
    error InvalidLayout(Layout check);
    /// @notice The caller is not the entry point of frame transactions: this is not a VERIFY frame.
    error NotFrameEntryPoint();
    /// @notice An instruction failed: this is not a frame transaction, or the protocol refused the approval.
    error FrameInstructionFailed();
    /// @notice The verifier of claims is the zero address.
    error InvalidVerifier();
    /// @notice The transaction does not prove the claim of `signer` on its signature hash.
    error MissingClaim(address signer);
    /// @notice `signer` is not active, or `next` is not an address that was never used.
    error InvalidRotation(address signer, address next);

    /// @dev The rules of the layout, one per check of `verifyFrame` and `rotateFrame`.
    enum Layout {
        VerifyFrameIndex, //        this is not frame 1
        VerifyFrameMode, //         frame 1 is not a VERIFY frame
        ProofFrameMode, //          frame 0 is not a PROOF frame
        RotationFrameMode, //       frame 2 is not a SENDER frame
        RotationFrameTarget, //     frame 2 is not a call of this account
        RotationFrameFlags, //      frame 2 has flags: an approval scope, or an atomic batch
        RotationFrameValue, //      frame 2 sends value
        RotationFrameExecutionGas, // frame 2 has less execution gas than ROTATE_EXECUTION_GAS
        RotationFrameStateGas, //   frame 2 has less state gas than ROTATE_STATE_GAS
        RotationFrameDataLength, // the data of frame 2 is not 68 bytes
        RotationFrameSelector, //   the data of frame 2 is not a call of `rotateFrame`
        RotationFrameSignerWord, // the signer is not an address in a clean word
        RotationFrameNextWord, //   the replacement is not an address in a clean word
        RotationFrameIndex, //      `rotateFrame` does not run in frame 2
        NotSender //                this account is not the sender of the transaction
    }

    constructor(IEntryPoint entryPoint_, address secp256k1Verifier_) LeanBunkerAccount(entryPoint_) {
        require(secp256k1Verifier_ != address(0), InvalidVerifier());
        secp256k1Verifier = secp256k1Verifier_;
        bytes memory code = BunkerFrameCode.BUNKER_FRAME_HELPER;
        address helper;
        assembly ("memory-safe") {
            helper := create(0, add(code, 32), mload(code))
        }
        require(helper.code.length != 0, FrameInstructionFailed());
        frameHelper = helper;
    }

    /// @notice The VERIFY frame of the account: approves execution and payment if the transaction has the layout of
    ///         this contract, its one PROOF frame is the signature of an active key on the signature hash, and the
    ///         rotation of frame 2 (that key to a replacement never used) is valid and has the gas it needs.
    /// @dev    Everything is checked before `APPROVE`, which is the last thing this function does. `APPROVE` exits
    ///         only the call of the helper, so code after it would still run, and a revert there would fail this
    ///         VERIFY frame; the protocol makes a failed VERIFY frame invalidate the transaction and rolls the
    ///         approval back with it (payer, nonce, maximum cost). Nothing could then commit with a payer and no
    ///         rotation, but the transaction would be lost and its signature exposed for nothing: so every check
    ///         that can fail is before it, and there is no code after it. It writes no storage and reads the
    ///         account's alone.
    ///         The signature hash covers every frame, so the signer signed the rotation, and the exact data and
    ///         limits of this check; the protocol makes the PROOF frames the only ones before this frame, and a
    ///         frame 1 that is a VERIFY frame makes the PROOF frame the only one.
    function verifyFrame() external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        require(_txParam(TXPARAM_CURRENT_FRAME_INDEX) == VERIFY_FRAME, InvalidLayout(Layout.VerifyFrameIndex));
        require(_frameParam(FRAMEPARAM_MODE, VERIFY_FRAME) == MODE_VERIFY, InvalidLayout(Layout.VerifyFrameMode));
        require(_frameParam(FRAMEPARAM_MODE, PROOF_FRAME) == MODE_PROOF, InvalidLayout(Layout.ProofFrameMode));

        _requireRotationFrame();
        // FRAMEDATALOAD reads past the end as zero; the length is 68, so these words are the data
        bytes32 selector = _frameData(ROTATION_FRAME, 0);
        // bytes4(selector) is the first four bytes, on purpose
        // forge-lint: disable-next-line(unsafe-typecast)
        require(bytes4(selector) == this.rotateFrame.selector, InvalidLayout(Layout.RotationFrameSelector));
        uint256 signerWord = uint256(_frameData(ROTATION_FRAME, 4));
        uint256 nextWord = uint256(_frameData(ROTATION_FRAME, 36));
        // a dirty word is a revert of the ABI decoder in the rotation frame, after the approval
        require(signerWord >> 160 == 0, InvalidLayout(Layout.RotationFrameSignerWord));
        require(nextWord >> 160 == 0, InvalidLayout(Layout.RotationFrameNextWord));
        // forge-lint: disable-next-line(unsafe-typecast): the words are clean
        (address signer, address next) = (address(uint160(signerWord)), address(uint160(nextWord)));

        _requireClaim(signer);
        require(_rotationValid(signer, next), InvalidRotation(signer, next));

        _approve(APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// @notice The rotation frame (frame 2): retires `signer`, the key that signed the transaction, and authorises
    ///         `next`. `verifyFrame` has checked that this call is the frame, and it is the only way these
    ///         functions run in a frame transaction.
    /// @dev    Self-only, as every function that changes the keys. The checks that remain are the inexpensive ones
    ///         that say what this function is: the frame, the sender, the claim. Outside a frame transaction the
    ///         instructions halt, so a user operation cannot rotate through here.
    function rotateFrame(address signer, address next) external onlySelf {
        require(_txParam(TXPARAM_CURRENT_FRAME_INDEX) == ROTATION_FRAME, InvalidLayout(Layout.RotationFrameIndex));
        require(_txParam(TXPARAM_SENDER) == uint256(uint160(address(this))), InvalidLayout(Layout.NotSender));
        _requireClaim(signer);
        require(_rotationValid(signer, next), InvalidRotation(signer, next));
        _rotate(signer, next);
    }

    /// @notice What a wallet must give the rotation frame: its execution and state gas limits are at least these, or
    ///         `verifyFrame` rejects the transaction. They are the least the contract accepts, not a recommendation:
    ///         a wallet adds a margin, because an invalid transaction exposes the signature (see the README).
    function minimumRotationLimits() external pure returns (uint256 executionGas, uint256 stateGas) {
        return (ROTATE_EXECUTION_GAS, ROTATE_STATE_GAS);
    }

    /// @dev Reverts unless frame 2 is a rotation this account can perform, as far as its frame goes: mode, target,
    ///      flags, value, limits and data length. The words of its data are the caller's to read.
    function _requireRotationFrame() private {
        require(_frameParam(FRAMEPARAM_MODE, ROTATION_FRAME) == MODE_SENDER, InvalidLayout(Layout.RotationFrameMode));
        require(
            _frameParam(FRAMEPARAM_RESOLVED_TARGET, ROTATION_FRAME) == uint256(uint160(address(this))),
            InvalidLayout(Layout.RotationFrameTarget)
        );
        require(_frameParam(FRAMEPARAM_FLAGS, ROTATION_FRAME) == 0, InvalidLayout(Layout.RotationFrameFlags));
        require(_frameParam(FRAMEPARAM_VALUE, ROTATION_FRAME) == 0, InvalidLayout(Layout.RotationFrameValue));
        require(
            _frameParam(FRAMEPARAM_EXECUTION_GAS_LIMIT, ROTATION_FRAME) >= ROTATE_EXECUTION_GAS,
            InvalidLayout(Layout.RotationFrameExecutionGas)
        );
        require(
            _frameParam(FRAMEPARAM_STATE_GAS_LIMIT, ROTATION_FRAME) >= ROTATE_STATE_GAS,
            InvalidLayout(Layout.RotationFrameStateGas)
        );
        require(
            _frameParam(FRAMEPARAM_DATA_LENGTH, ROTATION_FRAME) == ROTATE_DATA_LENGTH,
            InvalidLayout(Layout.RotationFrameDataLength)
        );
    }

    /// @dev Reverts unless the transaction proves the claim of `signer`'s ECDSA key on its signature hash, by the
    ///      protocol's verifier. The message of the claim is the hash itself: HASCLAIM does not read a zero as
    ///      "the hash", and the PROOF frame's zero message is what resolves to it.
    function _requireClaim(address signer) private {
        bytes32 key = bytes32(uint256(uint160(signer)));
        require(_hasClaim(secp256k1Verifier, key, bytes32(_txParam(TXPARAM_SIG_HASH))), MissingClaim(signer));
    }

    // ------------------------------------------------------------------ the instructions of EIP-8141
    // virtual: the tests answer them from a model of the transaction

    /// @dev TXPARAM(param).
    function _txParam(uint256 param) internal virtual returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(1), param)));
    }

    /// @dev FRAMEPARAM(param, frameIndex): halts for a frame that does not exist.
    function _frameParam(uint256 param, uint256 frameIndex) internal virtual returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(2), param, frameIndex)));
    }

    /// @dev FRAMEDATALOAD(offset, frameIndex): a word of the data of a frame that is not a PROOF frame, zero past the
    ///      end of the data.
    function _frameData(uint256 frameIndex, uint256 offset) internal virtual returns (bytes32) {
        return _instruction(abi.encodePacked(uint8(5), offset, frameIndex));
    }

    /// @dev HASCLAIM: whether a PROOF frame of the transaction proves (verifier, key, message).
    function _hasClaim(address verifier, bytes32 key, bytes32 message) internal virtual returns (bool) {
        return _instruction(abi.encodePacked(uint8(3), uint256(uint160(verifier)), key, message)) == bytes32(uint256(1));
    }

    /// @dev APPROVE(scope). It ends the call of the helper, not this one: nothing may revert after it.
    function _approve(uint256 scope) internal virtual {
        (bool ok,) = frameHelper.delegatecall(abi.encodePacked(uint8(4), scope));
        require(ok, FrameInstructionFailed());
    }

    function _instruction(bytes memory input) private returns (bytes32 word) {
        (bool ok, bytes memory output) = frameHelper.delegatecall(input);
        require(ok && output.length == 32, FrameInstructionFailed());
        // forge-lint: disable-next-line(unsafe-typecast): the output is 32 bytes
        return bytes32(output);
    }
}
