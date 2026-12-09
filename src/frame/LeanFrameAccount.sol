// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanAccount} from "../LeanAccount.sol";
import {FrameCode} from "./FrameCode.sol";

/// @title LeanFrameAccount
/// @notice LeanAccount, and the validation of frame transactions (EIP-8141) by the same signers. It adds no
///         storage and takes nothing away: the account still validates ERC-4337 user operations.
///
///         In a frame transaction a signature is not handed to the account. It is the proof of a PROOF frame,
///         which the protocol has checked by the scheme's verifier before any other frame runs, and of which the
///         account sees only the claim: (verifier, key, message). A frame transaction of this account has
///
///             one PROOF frame per signer    the claim IVerifier.frameClaim gives for its key, with a zero message
///                                           (which stands for the transaction's signature hash)
///             a VERIFY frame                target the account, data `verifyFrame()`
///             SENDER frames                 the calls, made by the protocol as the account
///
///         `verifyFrame` approves when the transaction has, for every signer, its claim on the signature hash.
///         That hash covers every frame, so the signers have signed the whole transaction. The rule is the one
///         of user operations: every signer, and nothing else.
///
///         The signers change as before, by a call of the account to itself: here a SENDER frame whose target is
///         the account, with `addSigner` or `removeSigner` as its data.
///
/// @dev    Written against ethereum/EIPs master d44d2fd4 (2026-12-07), and run on no client: none has that text
///         yet. The tests run this contract with the three instructions it needs answered by a model of the
///         transaction (test/frame), and run the code of the helper below instruction by instruction.
///
///         Solidity cannot emit the instructions of EIP-8141. They are in yul/FrameHelper.yul, one per call,
///         which this contract deploys once and reaches by DELEGATECALL, so that ADDRESS is the account, as
///         APPROVE requires. Outside a frame transaction they halt: `verifyFrame` reverts, and nothing else here
///         depends on them.
contract LeanFrameAccount is LeanAccount {
    /// @dev `ENTRY_POINT` of EIP-8141: the caller of a VERIFY frame.
    address internal constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 internal constant TXPARAM_SIG_HASH = 0x08;
    uint256 internal constant TXPARAM_CURRENT_FRAME_INDEX = 0x0A;
    uint256 internal constant FRAMEPARAM_ALLOWED_SCOPE = 0x06;

    /// @notice yul/FrameHelper.yul, deployed with this contract. It is never another address: code reached by
    ///         DELEGATECALL acts as the account.
    address public immutable frameHelper;

    /// @notice The caller is not the entry point of frame transactions: this is not a VERIFY frame.
    error NotFrameEntryPoint();
    /// @notice An instruction of EIP-8141 failed: this is not a frame transaction, or the protocol refused the
    ///         approval.
    error FrameInstructionFailed();
    /// @notice The scheme of this signer has no verifier for frame transactions.
    error NoFrameVerifier(uint256 signer);
    /// @notice The transaction does not prove this signer's claim on its signature hash.
    error MissingClaim(uint256 signer, address frameVerifier, bytes32 frameKey);
    /// @notice The flags of the frame allow no approval.
    error NothingToApprove();

    constructor(IEntryPoint entryPoint_) LeanAccount(entryPoint_) {
        bytes memory code = FrameCode.FRAME_HELPER;
        address helper;
        assembly ("memory-safe") {
            helper := create(0, add(code, 32), mload(code))
        }
        require(helper.code.length != 0, FrameInstructionFailed());
        frameHelper = helper;
    }

    /// @notice The VERIFY frame of this account: approves what the frame's flags allow (execution, payment or
    ///         both) if the transaction proves the claim of every signer on its signature hash.
    /// @dev    Nothing follows the approval. It writes no storage, and reads the account's alone.
    function verifyFrame() external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        uint256 count = _signers.length;
        require(count != 0, NoSigners());
        bytes32 sigHash = _sigHash();
        for (uint256 i = 0; i < count; i++) {
            Signer storage signer = _signers[i];
            (address frameVerifier, bytes32 frameKey) = signer.verifier.frameClaim(signer.key);
            require(frameVerifier != address(0), NoFrameVerifier(i));
            require(_hasClaim(frameVerifier, frameKey, sigHash), MissingClaim(i, frameVerifier, frameKey));
        }
        uint256 scope = _allowedScope();
        require(scope != 0, NothingToApprove());
        _approve(scope);
    }

    // ------------------------------------------------------------------ the instructions of EIP-8141
    // virtual: the tests answer them from a model of the transaction

    /// @dev TXPARAM(0x08): the signature hash of the transaction, which covers all of it but the proofs.
    function _sigHash() internal virtual returns (bytes32) {
        return _instruction(abi.encodePacked(uint8(1), TXPARAM_SIG_HASH));
    }

    /// @dev HASCLAIM: whether a PROOF frame of the transaction proves (verifier, key, message).
    function _hasClaim(address verifier, bytes32 key, bytes32 message) internal virtual returns (bool) {
        return _instruction(abi.encodePacked(uint8(3), uint256(uint160(verifier)), key, message)) == bytes32(uint256(1));
    }

    /// @dev FRAMEPARAM(0x06) of the frame that runs: the approval its flags allow.
    function _allowedScope() internal virtual returns (uint256) {
        bytes32 frame = _instruction(abi.encodePacked(uint8(1), TXPARAM_CURRENT_FRAME_INDEX));
        return uint256(_instruction(abi.encodePacked(uint8(2), FRAMEPARAM_ALLOWED_SCOPE, frame)));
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
