// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "../IVerifier.sol";
import {PortableAccountCore} from "../PortableAccountCore.sol";
import {FrameCode} from "./FrameCode.sol";
import {IFrameVerifier} from "./IFrameVerifier.sol";

/// Shared native claim checks for both wallet implementations.
abstract contract FrameValidation is PortableAccountCore {
    address internal constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 private constant TXPARAM_SIG_HASH = 0x08;
    uint256 internal constant TXPARAM_CURRENT_FRAME_INDEX = 0x0a;
    uint256 private constant FRAMEPARAM_ALLOWED_SCOPE = 0x06;

    address public immutable frameHelper;

    error NotFrameEntryPoint();
    error FrameInstructionFailed();
    error NoFrameVerifier(uint256 signer);
    error MissingClaim(uint256 signer, address frameVerifier, bytes32 key);
    error NothingToApprove();

    constructor(address frameHelper_) {
        require(frameHelper_.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME), FrameInstructionFailed());
        frameHelper = frameHelper_;
    }

    /// @notice Approve execution, payment, or both, as requested by the current frame.
    function verifyFrame() external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        _requireCurrentClaims();
        uint256 index = _txParam(TXPARAM_CURRENT_FRAME_INDEX);
        uint256 scope = _frameParam(index, FRAMEPARAM_ALLOWED_SCOPE);
        require(scope != 0, NothingToApprove());
        _approve(scope);
    }

    /// @notice Resolve a signer's Frames claim through its verifier. A valid claim has a nonzero verifier and key.
    function frameClaim(IVerifier verifier, bytes memory key)
        public
        view
        returns (address frameVerifier, bytes32 frameKey)
    {
        (bool ok, bytes memory answer) = address(verifier).staticcall(abi.encodeCall(IFrameVerifier.frameClaim, (key)));
        if (ok && answer.length == 64) return abi.decode(answer, (address, bytes32));
    }

    function _setInitialSigners(Signer[] memory list) internal {
        _checkSigners(list);
        _replaceSigners(list);
    }

    function _checkSigners(Signer[] memory list) internal view {
        require(list.length != 0, NoSigners());
        for (uint256 i = 0; i < list.length; i++) {
            _checkSigner(list, i);
        }
    }

    /// @dev Resolve once so native signer changes can also check the corresponding claim.
    function _checkSigner(Signer[] memory list, uint256 i)
        internal
        view
        returns (address frameVerifier, bytes32 frameKey)
    {
        IVerifier verifier = list[i].verifier;
        bytes memory key = list[i].key;
        (frameVerifier, frameKey) = _checkKey(verifier, key);
        bytes32 keyHash = keccak256(key);
        for (uint256 j = 0; j < i; j++) {
            require(
                address(verifier) != address(list[j].verifier) || keyHash != keccak256(list[j].key),
                DuplicateSigner(verifier, key)
            );
            (address previousVerifier, bytes32 previousKey) = frameClaim(list[j].verifier, list[j].key);
            require(
                frameVerifier != previousVerifier || frameKey != previousKey,
                DuplicateFrameClaim(frameVerifier, frameKey)
            );
        }
    }

    function _checkKey(IVerifier verifier, bytes memory key)
        internal
        view
        virtual
        returns (address frameVerifier, bytes32 frameKey)
    {
        require(address(verifier).code.length != 0, NotAVerifier(verifier));
        (frameVerifier, frameKey) = frameClaim(verifier, key);
        require(frameVerifier != address(0) && frameKey != bytes32(0), InvalidKey(verifier, key));
    }

    function _requireCurrentClaims() internal returns (bytes32 sigHash) {
        sigHash = _sigHash();
        Signer[] storage list = _signers();
        require(list.length != 0, NoSigners());
        for (uint256 i = 0; i < list.length; i++) {
            Signer storage signer = list[i];
            (address verifier, bytes32 key) = frameClaim(signer.verifier, signer.key);
            require(verifier != address(0) && key != bytes32(0), NoFrameVerifier(i));
            _requireClaim(i, verifier, key, sigHash);
        }
    }

    function _requireClaim(uint256 index, address frameVerifier, bytes32 frameKey, bytes32 sigHash) internal {
        require(_hasClaim(frameVerifier, frameKey, sigHash), MissingClaim(index, frameVerifier, frameKey));
    }

    function _txParam(uint256 param) internal returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(1), param)));
    }

    function _frameParam(uint256 index, uint256 param) internal returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(2), param, index)));
    }

    function _sigHash() internal returns (bytes32) {
        return bytes32(_txParam(TXPARAM_SIG_HASH));
    }

    function _hasClaim(address verifier, bytes32 key, bytes32 message) private returns (bool) {
        return _instruction(abi.encodePacked(uint8(3), uint256(uint160(verifier)), key, message)) == bytes32(uint256(1));
    }

    function _approve(uint256 scope) internal virtual {
        _terminalInstruction(abi.encodePacked(uint8(4), scope));
    }

    function _isDelegated() internal view returns (bool) {
        if (address(this).code.length != 23) return false;
        bytes32 hash = address(this).codehash;
        return hash == keccak256(abi.encodePacked(hex"ef0100", IMPLEMENTATION))
            || hash == keccak256(abi.encodePacked(hex"ef0101", IMPLEMENTATION));
    }

    function _migrate(address target, bytes calldata initData) internal override {
        if (!_isDelegated()) return super._migrate(target, initData);
        _prepareMigration(target, initData);
        _setSelfDelegate(target);
    }

    function _setSelfDelegate(address delegate) internal virtual {
        _terminalInstruction(abi.encodePacked(uint8(5), uint256(uint160(delegate))));
    }

    function _instruction(bytes memory input) internal virtual returns (bytes32) {
        (bool ok, bytes memory output) = frameHelper.delegatecall(input);
        require(ok && output.length == 32, FrameInstructionFailed());
        return abi.decode(output, (bytes32));
    }

    /// @dev APPROVE and SETSELFDELEGATE return no data when they end the helper call. The enclosing frame
    ///      must also succeed for the protocol to retain the approval or pending delegation.
    function _terminalInstruction(bytes memory input) internal {
        (bool ok, bytes memory output) = frameHelper.delegatecall(input);
        require(ok && output.length == 0, FrameInstructionFailed());
    }
}
