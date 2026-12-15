// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "../IPortableAccountCore.sol";
import {FrameCode} from "../frame/FrameCode.sol";
import {FrameValidation} from "../frame/FrameValidation.sol";

/// @dev Before activation the only permitted SENDER frame is a single migration to self.
abstract contract BootFrames is FrameValidation {
    uint256 private constant TXPARAM_FRAME_COUNT = 0x09;
    uint256 private constant FRAMEPARAM_RESOLVED_TARGET = 0x00;
    uint256 private constant FRAMEPARAM_MODE = 0x02;
    uint256 private constant FRAMEPARAM_VALUE = 0x08;
    uint256 private constant VERIFY = 1;
    uint256 private constant SENDER = 2;
    uint256 private constant APPROVE_EXECUTION = 2;
    uint256 private constant APPROVE_EXECUTION_AND_PAYMENT = 3;

    error InvalidBootFrame();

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

    /// @dev Execution approval covers all subsequent SENDER frames. Allow one zero-value self migration,
    ///      optionally preceded by a separate VERIFY frame paying for it.
    function _checkFrame(uint256 index, uint256 scope) internal override {
        uint256 count = _txParam(TXPARAM_FRAME_COUNT);
        uint256 next = index + 1;
        if (scope == APPROVE_EXECUTION) {
            require(next < count && _frameParam(next, FRAMEPARAM_MODE) == VERIFY, InvalidBootFrame());
            ++next;
        } else {
            require(scope == APPROVE_EXECUTION_AND_PAYMENT, InvalidBootFrame());
        }
        require(
            next + 1 == count && _frameParam(next, FRAMEPARAM_MODE) == SENDER
                && _frameParam(next, FRAMEPARAM_RESOLVED_TARGET) == uint160(address(this))
                && _frameParam(next, FRAMEPARAM_VALUE) == 0,
            InvalidBootFrame()
        );
        // FRAMEDATALOAD at offset zero returns the selector in the first four bytes.
        bytes32 firstWord = _instruction(abi.encodePacked(uint8(6), uint256(0), next));
        // forge-lint: disable-next-line(unsafe-typecast)
        require(bytes4(firstWord) == IPortableAccountCore.migrate.selector, InvalidBootFrame());
    }
}
