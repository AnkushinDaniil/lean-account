// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "./IVerifier.sol";

// ERC-7201 namespace shared by the bootloader, deployed proxies and delegated EOAs.
// keccak256(abi.encode(uint256(keccak256("leanaccount.storage.LeanAccount")) - 1)) & ~bytes32(uint256(0xff))
bytes32 constant SIGNER_STORAGE = 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00;

/// @notice One ordered, nonempty list. Every signer must authorize a change of implementation.
///         The list lives at the account address and survives migration, including any prior rotations.
interface IPortableAccountCore {
    struct Signer {
        IVerifier verifier;
        bytes key;
    }

    /// @custom:storage-location erc7201:leanaccount.storage.LeanAccount
    struct Layout {
        Signer[] signers;
        uint256 updateNonce;
    }

    event SignerAdded(IVerifier indexed verifier, bytes key);
    event SignerRemoved(IVerifier indexed verifier, bytes key);
    event Migrated(address indexed implementation);

    error AlreadyInitialized();
    error NoSigners();
    error NotAVerifier(IVerifier verifier);
    error InvalidKey(IVerifier verifier, bytes key);
    error DuplicateSigner(IVerifier verifier, bytes key);
    error DuplicateFrameClaim(address frameVerifier, bytes32 frameKey);
    error NotSelf();
    error InvalidImplementation(address implementation);
    error NotPortableAccount();
    error SignersChanged();
    error UpdateNonceChanged();

    function signers() external view returns (Signer[] memory);

    /// @notice Starts at zero after initialization. Each rotation and each migration adds one.
    ///         Independent of the transport's transaction or UserOperation nonce.
    function updateNonce() external view returns (uint256);

    /// @notice Run the destination's optional setup and switch code in one operation.
    ///         The user must trust the destination code, which gains full control of the account.
    function migrate(address implementation, bytes calldata initData) external;
}

/// @notice A migration destination checks that it can use the current keys and reports its layout.
///         Called on the implementation itself, never through an account proxy.
interface IPortableImplementation {
    function checkSigners(IPortableAccountCore.Signer[] calldata current) external view returns (bytes32);
}
