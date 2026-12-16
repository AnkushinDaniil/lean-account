// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {PortableAccountCore} from "./PortableAccountCore.sol";
import {SignerValidation} from "./SignerValidation.sol";

/// @dev A destination opts into receiving the application from this EntryPoint immediately after installation.
interface IExecution4337 {
    function supportsExecution4337(address caller, bytes4 selector) external view returns (bool);
}

/// @dev Shared by the bootloader and the installed wallet. Only the installed wallet allows rotation.
abstract contract Validation4337 is PortableAccountCore {
    using TransientSlot for *;

    bytes4 internal constant UPDATE_VERSION = "BL01";
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant UPDATE_TYPEHASH =
        keccak256("ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)");
    bytes32 private constant PENDING_EXECUTION = keccak256("leanaccount.storage.PendingExecution");

    error InvalidUpdate();
    error PendingExecution();
    error UnsupportedExecution();

    /// @notice Call on the source implementation. For a fresh proxy use its predicted address,
    ///         zero update nonce and the ordered initial list. userOpHash already binds the application.
    function validationUpdateHash(
        address account,
        uint256 nonce,
        Signer[] memory current,
        bytes32 userOpHash,
        bytes calldata update
    ) public view returns (bytes32) {
        bytes32 state = keccak256(abi.encode(IMPLEMENTATION, nonce, current));
        return _typedDataHash(
            account, keccak256(abi.encode(UPDATE_TYPEHASH, UPDATE_VERSION, state, userOpHash, keccak256(update)))
        );
    }

    function _typedDataHash(address account, bytes32 message) internal view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("LeanAccount"), keccak256("1"), block.chainid, account));
        return MessageHashUtils.toTypedDataHash(domain, message);
    }

    /// @dev BL01 || uint32(update.length) || update || length-prefixed signatures.
    ///      Authenticate every byte before decoding the optional rotation or writing any state.
    function _validate4337(PackedUserOperation calldata op, bytes32 userOpHash) internal returns (uint256) {
        bytes calldata sig = op.signature;
        Signer[] memory current = _signers();
        if (sig.length >= 4 && bytes4(sig[:4]) == UPDATE_VERSION) {
            if (sig.length < 8) return 1;
            uint256 end = 8 + uint256(uint32(bytes4(sig[4:8])));
            if (end < 28 || end > sig.length) return 1;
            bytes calldata update = sig[8:end];
            bytes32 digest = validationUpdateHash(address(this), updateNonce(), current, userOpHash, update);
            if (SignerValidation.validate(current, sig[end:], digest) != 0) return 1;
            _applyUpdate(update, op.callData);
        } else if (SignerValidation.validate(current, sig, userOpHash) != 0) {
            return 1;
        }
        // EntryPoint validates the entire bundle before executing any calls. A later update
        // must never redirect an earlier call. The flag expires at the transaction boundary.
        if (op.callData.length != 0) PENDING_EXECUTION.asBoolean().tstore(true);
        return 0;
    }

    /// @dev bytes20(target) || optional abi.encode(next, proofs). A zero target means rotation only.
    ///      No arbitrary initData or application code runs during validation.
    function _applyUpdate(bytes calldata update, bytes calldata application) private {
        require(!PENDING_EXECUTION.asBoolean().tload(), PendingExecution());
        address target = address(bytes20(update[:20]));
        if (update.length > 20) _rotate4337(update[20:]);
        else require(target != address(0), InvalidUpdate());

        if (target != address(0)) {
            _authorizeMigration();
            // SETSELFDELEGATE takes effect only at the end of the outer transaction.
            require(!_isDelegated(), InvalidUpdate());
            _migrate(target, update[:0]);
        }
        if (application.length != 0) {
            address destination = target == address(0) ? IMPLEMENTATION : target;
            require(
                application.length >= 4
                    && IExecution4337(destination).supportsExecution4337(msg.sender, bytes4(application[:4])),
                UnsupportedExecution()
            );
        }
    }

    function _rotate4337(bytes calldata) internal virtual {
        revert InvalidUpdate();
    }
}
