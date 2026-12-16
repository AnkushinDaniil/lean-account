// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PortableAccountCore} from "./PortableAccountCore.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Validation4337, IExecution4337} from "./Validation4337.sol";
import {IVerifier} from "./IVerifier.sol";
import {LeanAccount} from "./LeanAccount.sol";
import {SignerValidation} from "./SignerValidation.sol";

/// @notice A Frames account with an additional ERC-4337 entry point. Both paths use the same signer list.
contract LeanAccountWith4337 is LeanAccount, BaseAccount, Validation4337, IExecution4337 {
    bytes3 private constant ECDSA_DISABLED_PREFIX = 0xef0101;

    bytes32 private constant SIGNER_TYPEHASH = keccak256("Signer(address verifier,bytes key)");
    bytes32 private constant SET_SIGNERS_TYPEHASH =
        keccak256("SetSigners(Signer[] signers)Signer(address verifier,bytes key)");
    bytes32 private constant INITIALIZE_TYPEHASH =
        keccak256("Initialize4337(address implementation,Signer[] signers)Signer(address verifier,bytes key)");

    /// @custom:storage-location erc7201:leanaccount.storage.SignerProofs
    struct SignerProofs {
        mapping(bytes32 => bool) registered;
    }

    bytes32 private constant SIGNER_PROOFS_SLOT = 0xf26fd53e346e694f41e619ed16958c68358c9274890e9adcecad906f76beb100;

    IEntryPoint private immutable ENTRY_POINT;
    address private immutable SENDER_CREATOR;

    error NotInitializer();
    error FramesInitializationRequired();
    error InvalidProof();

    constructor(IEntryPoint entryPoint_, address frameHelper_) LeanAccount(new Signer[](0), frameHelper_) {
        ENTRY_POINT = entryPoint_;
        // Avoid a call back into the EntryPoint during validation (ERC-7562).
        SENDER_CREATOR = address(entryPoint_.senderCreator());
    }

    /// @notice Initialize an ERC-1967 proxy at creation, or a delegated EOA in a call to itself.
    ///         This path does not execute Frame instructions.
    function initialize4337(Signer[] memory signers_) external {
        _requireUninitialized();
        require(msg.sender == address(this) || address(this).code.length == 0, NotInitializer());
        // A newly ECDSA-disabled EOA must prove its incoming signer set through the Frames initializer.
        require(
            address(this).code.length != 23 || bytes3(address(this).code) != ECDSA_DISABLED_PREFIX,
            FramesInitializationRequired()
        );
        _setInitialSigners(signers_);
    }

    /// @notice EIP-7702 setup via a sponsored UserOperation. The delegation authorizes code only.
    ///         The EOA separately signs the initial policy. The incoming signers authorize the UserOperation.
    function initializeSponsored4337(Signer[] calldata signers_, bytes calldata authorization) external {
        _requireUninitialized();
        require(msg.sender == SENDER_CREATOR, NotInitializer());
        require(address(this).codehash == keccak256(abi.encodePacked(hex"ef0100", IMPLEMENTATION)), NotInitializer());
        (address recovered, ECDSA.RecoverError err,) =
            ECDSA.tryRecoverCalldata(sponsoredSetupHash(address(this), signers_), authorization);
        require(err == ECDSA.RecoverError.NoError && recovered == address(this), InvalidProof());
        _setInitialSigners(signers_);
    }

    /// @notice Call on the implementation before signing the delegation. This authorization is for setup only.
    function sponsoredSetupHash(address account, Signer[] memory signers_) public view returns (bytes32) {
        bytes32 message = keccak256(abi.encode(INITIALIZE_TYPEHASH, IMPLEMENTATION, _hashSigners(signers_)));
        return _typedDataHash(account, message);
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return ENTRY_POINT;
    }

    /// @notice Prove possession of a proposed signer list without adding the proofs to a UserOperation.
    ///         A relay can submit this first when the proofs would exceed the public mempool size limit.
    function proveSigners4337(Signer[] memory signers_, bytes[] calldata proofs) external {
        _checkSigners(signers_);
        bytes32 digest = setSignersHash(signers_);
        _requireSignerProofs(signers_, proofs, digest);
        _signerProofs().registered[digest] = true;
    }

    /// @notice Replace the signer list via a self-call. The current signers authorize the UserOperation.
    ///         Pass the new signers' proofs here, or an empty array after registering them separately.
    function setSigners4337(Signer[] memory signers_, bytes[] calldata proofs) external onlySelf {
        _setSigners4337(signers_, proofs);
    }

    /// @notice Use directly as UserOperation callData. The current signers authorize the entire
    ///         operation. The proposed signers prove possession as in setSigners4337.
    function setSignersAndMigrate4337(
        Signer[] memory next,
        bytes[] calldata proofs,
        address target,
        bytes calldata initData
    ) external {
        _requireFromEntryPoint();
        _setSigners4337(next, proofs);
        _migrate(target, initData);
    }

    function _rotate4337(bytes calldata rotation) internal override {
        (Signer[] memory next, bytes[] memory proofs) = abi.decode(rotation, (Signer[], bytes[]));
        _setSigners4337(next, proofs);
    }

    function _setSigners4337(Signer[] memory signers_, bytes[] memory proofs) private {
        _checkSigners(signers_);
        bytes32 digest = setSignersHash(signers_);
        SignerProofs storage signerProofs = _signerProofs();
        if (proofs.length == 0) {
            require(signerProofs.registered[digest], InvalidProof());
        } else {
            _requireSignerProofs(signers_, proofs, digest);
        }
        delete signerProofs.registered[digest];
        _replaceSigners(signers_);
    }

    /// @notice The EIP-712 digest each proposed signer signs to prove possession for this ordered list.
    function setSignersHash(Signer[] memory signers_) public view returns (bytes32) {
        return _typedDataHash(address(this), keccak256(abi.encode(SET_SIGNERS_TYPEHASH, _hashSigners(signers_))));
    }

    function _hashSigners(Signer[] memory signers_) private pure returns (bytes32) {
        bytes32[] memory hashes = new bytes32[](signers_.length);
        for (uint256 i = 0; i < hashes.length; ++i) {
            hashes[i] = keccak256(abi.encode(SIGNER_TYPEHASH, signers_[i].verifier, keccak256(signers_[i].key)));
        }
        return keccak256(abi.encodePacked(hashes));
    }

    function _requireSignerProofs(Signer[] memory signers_, bytes[] memory proofs, bytes32 digest) private view {
        require(proofs.length == signers_.length, InvalidProof());
        for (uint256 i = 0; i < signers_.length; ++i) {
            require(SignerValidation.verify(signers_[i], digest, proofs[i]), InvalidProof());
        }
    }

    function _signerProofs() private pure returns (SignerProofs storage layout) {
        assembly ("memory-safe") {
            layout.slot := SIGNER_PROOFS_SLOT
        }
    }

    function _checkKey(IVerifier verifier, bytes memory key)
        internal
        view
        override
        returns (address frameVerifier, bytes32 frameKey)
    {
        (frameVerifier, frameKey) = super._checkKey(verifier, key);
        require(verifier.isKey(key), InvalidKey(verifier, key));
    }

    function _authorizeMigration() internal override(LeanAccount, PortableAccountCore) {
        if (msg.sender != address(ENTRY_POINT)) super._authorizeMigration();
    }

    function supportsExecution4337(address caller, bytes4 selector) external view returns (bool) {
        return caller == address(ENTRY_POINT)
            && (selector == BaseAccount.execute.selector || selector == BaseAccount.executeBatch.selector);
    }

    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        override
        returns (uint256)
    {
        return _validate4337(userOp, userOpHash);
    }
}
