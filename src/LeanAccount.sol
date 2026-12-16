// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IPortableImplementation, SIGNER_STORAGE} from "./IPortableAccountCore.sol";
import {FrameValidation} from "./frame/FrameValidation.sol";

/// @notice Frames-only account. A blank implementation can be a migration target or EOA delegate.
///         A standalone deployment with initial signers has fixed code.
contract LeanAccount is FrameValidation, TokenCallbackHandler, IPortableImplementation {
    uint256 private constant FRAMEPARAM_RESOLVED_TARGET = 0x00;
    uint256 private constant FRAMEPARAM_STATUS = 0x05;

    error UpdateFailed();

    constructor(Signer[] memory initialSigners, address frameHelper_) FrameValidation(frameHelper_) {
        if (initialSigners.length != 0) _setInitialSigners(initialSigners);
    }

    /// @notice Initialize an account in a self-call after installing its delegate. Include this call in the
    ///         same atomic frame batch as the installation, with possession claims from every new signer.
    function initialize(Signer[] calldata signers_) external onlySelf {
        _requireUninitialized();
        _setFrameSigners(signers_, _sigHash());
    }

    /// @notice Replace the signer list in a self-call. The same transaction must prove claims under every
    ///         current signer and every proposed signer, even when execution has already been approved.
    function setSigners(Signer[] calldata signers_) external onlySelf {
        _setFrameSigners(signers_, _requireCurrentClaims());
    }

    /// @notice Rotate and migrate in one SENDER self-call. All current and proposed signers must
    ///         prove claims for the same transaction. The destination must accept the new list.
    function setSignersAndMigrate(Signer[] calldata next, address target, bytes calldata initData) external onlySelf {
        _setFrameSigners(next, _requireCurrentClaims());
        _migrate(target, initData);
    }

    /// @notice Call the implementation directly at the start of an atomic application batch.
    ///         Skip that batch if the preceding account update failed, even after changing wallets.
    function requireUpdateSuccess() external {
        uint256 previous = _txParam(TXPARAM_CURRENT_FRAME_INDEX) - 1;
        require(
            _frameParam(previous, FRAMEPARAM_RESOLVED_TARGET) == uint160(msg.sender)
                && _frameParam(previous, FRAMEPARAM_STATUS) == 1,
            UpdateFailed()
        );
    }

    function checkSigners(Signer[] calldata current) external view returns (bytes32) {
        require(address(this) == IMPLEMENTATION, NotPortableAccount());
        _checkSigners(current);
        return SIGNER_STORAGE;
    }

    function _authorizeMigration() internal virtual override onlySelf {
        // A legacy EOA can still originate a self-call. Require the active policy as well.
        if (_isDelegated()) _requireCurrentClaims();
    }

    function _setFrameSigners(Signer[] memory list, bytes32 sigHash) private {
        require(list.length != 0, NoSigners());
        for (uint256 i = 0; i < list.length; i++) {
            (address verifier, bytes32 key) = _checkSigner(list, i);
            _requireClaim(i, verifier, key, sigHash);
        }
        _replaceSigners(list);
    }
}
