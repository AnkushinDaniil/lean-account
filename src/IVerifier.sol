// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IVerifier
/// @notice ERC-4337 signature verification for a key stored by the account. A dual account requires
///         the same adapter to implement IFrameVerifier for that key.
/// @dev During UserOperation validation, read no storage and return false for invalid signatures.
interface IVerifier {
    /// @notice Whether the account may register this encoded key.
    function isKey(bytes calldata key) external view returns (bool);

    /// @notice True if `signature` is a signature of `hash` under `key`.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bool);
}
