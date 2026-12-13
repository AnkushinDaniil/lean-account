// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IFrameVerifier
/// @notice Maps an account key to the claim checked by EIP-8141 HASCLAIM.
///         The PROOF frame performs signature verification.
interface IFrameVerifier {
    /// @notice Return the proof verifier and claim key, or (0, 0) for an unsupported key.
    ///         The account requires both fields to be nonzero.
    function frameClaim(bytes calldata key) external view returns (address frameVerifier, bytes32 frameKey);
}
