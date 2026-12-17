// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IFrameVerifier
/// @notice Maps an account key to the claim checked by EIP-8141 HASCLAIM.
///         The PROOF frame performs signature verification.
interface IFrameVerifier {
    /// @notice Return the proof verifier and its 32–64 byte claim key, or (address(0), "") if unsupported.
    ///         The key excludes the length prefix and must contain at least one nonzero byte.
    function frameClaim(bytes calldata key) external view returns (address frameVerifier, bytes memory frameKey);
}
