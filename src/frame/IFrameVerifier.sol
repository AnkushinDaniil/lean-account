// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IFrameVerifier
/// @notice What the verifier of a scheme (IVerifier) may also say, for frame transactions (EIP-8141): the claim
///         that stands for a signature under one of its keys. LeanFrameAccount knows the claims of the two schemes
///         it was deployed with, and asks the verifier of any other.
interface IFrameVerifier {
    /// @notice The claim of a signature under `key`: a PROOF frame whose verifier is `frameVerifier` and whose
    ///         key is `frameKey` proves it. A zero `frameVerifier`: none.
    function frameClaim(bytes calldata key) external view returns (address frameVerifier, bytes32 frameKey);
}
