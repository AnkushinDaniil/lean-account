// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";

/// The verifier of leanSphincs (src/LeanSphincs.sol). `P` and `root` are the halves of the 36-byte public key,
/// 18 bytes each at the start of their words; the message is 36 bytes, `m0` then the first 4 bytes of `m1`.
interface ILeanSphincs {
    function verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) external pure returns (bool);
}

/// @title LeanAccount
/// @notice An ERC-4337 account whose only key is a leanSphincs public key: a user operation is valid if its
///         `signature` is a leanSphincs signature (5,646 bytes) of the 36-byte message
///
///             userOpHash || 0x00000000
///
///         under that key. There is no ECDSA key and no other way in.
/// @dev    The key, the verifier and the EntryPoint are immutable: the account has no storage, and its key
///         cannot be rotated. `execute` and `executeBatch` (BaseAccount) are open to the EntryPoint only.
contract LeanAccount is BaseAccount, TokenCallbackHandler {
    IEntryPoint private immutable ENTRY_POINT;
    /// @notice The leanSphincs verifier, shared by every account.
    ILeanSphincs public immutable verifier;
    /// @notice The public seed `P`: the bytes 0 to 17 of the public key.
    bytes18 public immutable pkSeed;
    /// @notice The root of the top tree: the bytes 18 to 35 of the public key.
    bytes18 public immutable pkRoot;

    /// @notice The root is zero: not a key (an argument left unset).
    error ZeroRoot();

    constructor(IEntryPoint entryPoint_, ILeanSphincs verifier_, bytes18 pkSeed_, bytes18 pkRoot_) {
        require(pkRoot_ != 0, ZeroRoot());
        ENTRY_POINT = entryPoint_;
        verifier = verifier_;
        pkSeed = pkSeed_;
        pkRoot = pkRoot_;
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return ENTRY_POINT;
    }

    /// @dev The verifier answers false to anything that is not a valid signature, whatever its length, and never
    ///      reverts, so a bad signature is SIG_VALIDATION_FAILED and not a revert. A `bytes18` widens to a word
    ///      with zeros after it, which is how the verifier takes the two halves of the key; the bytes 32 to 35
    ///      of the message are the zeros of `m1`.
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        override
        returns (uint256)
    {
        return verifier.verify(pkSeed, pkRoot, userOpHash, 0, userOp.signature)
            ? SIG_VALIDATION_SUCCESS
            : SIG_VALIDATION_FAILED;
    }

    receive() external payable {}
}
