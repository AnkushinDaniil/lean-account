// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IVerifier
/// @notice A signature scheme, as a LeanAccount uses it. A verifier holds no key and no state: an account keeps
///         its own key and hands it over at each call, so one deployed verifier serves every account.
/// @dev    A verifier is called during the validation of a user operation (ERC-7562) and of a frame transaction
///         (EIP-8141): it reads no storage, and `verify` answers false to what is not a signature, of any
///         length, where it could revert.
interface IVerifier {
    /// @notice True if `key` is a public key of the scheme in its one encoding. An account takes no other key:
    ///         `verify` would refuse every signature under it.
    function isKey(bytes calldata key) external view returns (bool);

    /// @notice True if `signature` is a signature of `hash` under `key`.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bool);

    /// @notice The claim that stands for a signature under `key` in a frame transaction (EIP-8141): a PROOF frame
    ///         whose verifier is `frameVerifier` and whose key is `frameKey` proves it, and a LeanFrameAccount
    ///         tests for it with HASCLAIM. A zero `frameVerifier`: the scheme has no frame verifier, and an
    ///         account with such a signer validates no frame transaction.
    function frameClaim(bytes calldata key) external view returns (address frameVerifier, bytes32 frameKey);
}
