// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "../IPortableAccountCore.sol";
import {FrameCode} from "../frame/FrameCode.sol";
import {FrameValidation} from "../frame/FrameValidation.sol";

/// @dev Require migration before any application call in the first Frame transaction.
abstract contract BootFrames is FrameValidation {
    uint256 private constant TXPARAM_FRAME_COUNT = 0x09;
    uint256 private constant FRAMEPARAM_RESOLVED_TARGET = 0x00;
    uint256 private constant FRAMEPARAM_MODE = 0x02;
    uint256 private constant FRAMEPARAM_FLAGS = 0x03;
    uint256 private constant FRAMEPARAM_DATA_LENGTH = 0x04;
    uint256 private constant FRAMEPARAM_STATUS = 0x05;
    uint256 private constant FRAMEPARAM_VALUE = 0x08;
    uint256 private constant VERIFY = 1;
    uint256 private constant SENDER = 2;
    uint256 private constant ATOMIC_BATCH_FLAG = 4;
    uint256 private constant APPROVE_EXECUTION = 2;
    uint256 private constant APPROVE_EXECUTION_AND_PAYMENT = 3;

    error InvalidBootFrame();
    error UpdateFailed();

    constructor() FrameValidation(_deployHelper()) {}

    function _deployHelper() private returns (address helper) {
        bytes memory code = FrameCode.FRAME_HELPER;
        assembly ("memory-safe") {
            helper := create(0, add(code, 32), mload(code))
        }
    }

    // The generic factory cannot assume native support. Check each distinct claim at first use.
    function _requireCurrentClaims() internal override returns (bytes32 sigHash) {
        sigHash = _sigHash();
        Signer[] memory list = _signers();
        require(list.length != 0, NoSigners());
        for (uint256 i; i < list.length; ++i) {
            (address verifier, bytes32 key) = _checkSigner(list, i);
            _requireClaim(i, verifier, key, sigHash);
        }
    }

    /// @notice Call the bootloader implementation directly as the first frame of an atomic application
    ///         batch. Reverting here skips the application if the preceding account update failed.
    function requireUpdateSuccess() external {
        uint256 previous = _txParam(TXPARAM_CURRENT_FRAME_INDEX) - 1;
        require(
            _frameParam(previous, FRAMEPARAM_RESOLVED_TARGET) == uint160(msg.sender)
                && _frameParam(previous, FRAMEPARAM_STATUS) == 1,
            UpdateFailed()
        );
    }

    /// @dev VERIFY is static. Permit a separate payer, then SENDER migrate, then optionally
    ///      [SENDER guard, SENDER application]. Only the bracketed frames revert together.
    function _checkFrame(uint256 index, uint256 scope) internal override {
        uint256 count = _txParam(TXPARAM_FRAME_COUNT);
        uint256 next = index + 1;
        if (scope == APPROVE_EXECUTION) {
            require(next < count && _frameParam(next, FRAMEPARAM_MODE) == VERIFY, InvalidBootFrame());
            ++next;
        } else {
            require(scope == APPROVE_EXECUTION_AND_PAYMENT, InvalidBootFrame());
        }
        require(count == next + 1 || count == next + 3, InvalidBootFrame());
        _requireCall(next, address(this), 0, IPortableAccountCore.migrate.selector);
        if (count == next + 1) return;

        // Keep the guard independent of the destination now installed at the proxy.
        _requireCall(next + 1, IMPLEMENTATION, ATOMIC_BATCH_FLAG, this.requireUpdateSuccess.selector);
        require(
            _frameParam(next + 1, FRAMEPARAM_DATA_LENGTH) == 4 && _frameParam(next + 2, FRAMEPARAM_MODE) == SENDER
                && _frameParam(next + 2, FRAMEPARAM_FLAGS) == 0,
            InvalidBootFrame()
        );
    }

    function _requireCall(uint256 index, address target, uint256 flags, bytes4 selector) private {
        require(
            _frameParam(index, FRAMEPARAM_MODE) == SENDER && _frameParam(index, FRAMEPARAM_FLAGS) == flags
                && _frameParam(index, FRAMEPARAM_RESOLVED_TARGET) == uint160(target)
                && _frameParam(index, FRAMEPARAM_VALUE) == 0,
            InvalidBootFrame()
        );
        // FRAMEDATALOAD at offset zero returns the selector in the first four bytes.
        bytes32 firstWord = _instruction(abi.encodePacked(uint8(6), uint256(0), index));
        // forge-lint: disable-next-line(unsafe-typecast)
        require(bytes4(firstWord) == selector, InvalidBootFrame());
    }
}
