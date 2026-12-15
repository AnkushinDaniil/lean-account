// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IVerifier} from "../IVerifier.sol";
import {FrameCode} from "./FrameCode.sol";
import {IFrameVerifier} from "./IFrameVerifier.sol";

/// @notice An account that approves EIP-8141 frames only after every current signer has proved a claim on
///         the canonical signature hash. The same signer storage is used by the ERC-4337 extension.
contract LeanFrameOnlyAccount is TokenCallbackHandler {
    struct Signer {
        IVerifier verifier;
        bytes key;
    }

    /// @custom:storage-location erc7201:leanaccount.storage.LeanAccount
    struct Layout {
        Signer[] signers;
    }

    bytes32 internal constant LAYOUT_SLOT = 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00;
    address internal constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 private constant TXPARAM_SIG_HASH = 0x08;
    uint256 private constant TXPARAM_CURRENT_FRAME_INDEX = 0x0a;
    uint256 private constant FRAMEPARAM_ALLOWED_SCOPE = 0x06;

    address internal immutable IMPLEMENTATION = address(this);
    address public immutable frameHelper;

    event SignerAdded(IVerifier indexed verifier, bytes key);
    event SignerRemoved(IVerifier indexed verifier, bytes key);
    event SelfDelegated(address indexed delegate);

    error AlreadyInitialized();
    error NoSigners();
    error NotAVerifier(IVerifier verifier);
    error InvalidKey(IVerifier verifier, bytes key);
    error DuplicateSigner(IVerifier verifier, bytes key);
    error DuplicateFrameClaim(address frameVerifier, bytes32 frameKey);
    error NotSelf();
    error NotFrameEntryPoint();
    error FrameInstructionFailed();
    error NoFrameVerifier(uint256 signer);
    error MissingClaim(uint256 signer, address frameVerifier, bytes32 frameKey);
    error NothingToApprove();
    error InvalidDelegate(address delegate);

    modifier onlySelf() {
        require(msg.sender == address(this), NotSelf());
        _;
    }

    /// @param initialSigners The signer list for a standalone account. An empty list creates a delegate
    ///                       implementation whose own address cannot be initialized later.
    /// @param frameHelper_ The already deployed opcode helper with the runtime built from yul/FrameHelper.yul.
    constructor(Signer[] memory initialSigners, address frameHelper_) {
        require(frameHelper_.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME), FrameInstructionFailed());
        frameHelper = frameHelper_;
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
        bytes32 sigHash = _requireCurrentClaims();
        _setFrameSigners(signers_, sigHash);
    }

    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    function checkSigners(Signer[] calldata signers_) external view {
        _checkSigners(signers_);
    }

    /// @notice Approve execution, payment, or both, as requested by the current frame.
    function verifyFrame() external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        _requireCurrentClaims();
        uint256 scope = _allowedScope();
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

    /// @notice Redelegate an EOA in a self-call authorized by all current signers. EIP-7851 permanently
    ///         switches off the EOA's legacy transaction and delegation authority.
    function setSelfDelegate(address delegate) external onlySelf {
        _requireCurrentClaims();
        bytes memory code = delegate.code;
        require(code.length != 0 && code[0] != 0xef, InvalidDelegate(delegate));
        emit SelfDelegated(delegate);
        _setSelfDelegate(delegate);
    }

    function implementation() external view returns (address) {
        return IMPLEMENTATION;
    }

    function _requireUninitialized() internal view {
        require(address(this) != IMPLEMENTATION && _signers().length == 0, AlreadyInitialized());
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
        private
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

    function _replaceSigners(Signer[] memory signers_) internal {
        Layout storage layout = _layout();
        for (uint256 i = 0; i < layout.signers.length; i++) {
            Signer storage signer = layout.signers[i];
            emit SignerRemoved(signer.verifier, signer.key);
        }
        layout.signers = signers_;
        for (uint256 i = 0; i < signers_.length; i++) {
            Signer memory signer = signers_[i];
            emit SignerAdded(signer.verifier, signer.key);
        }
    }

    function _signers() internal view returns (Signer[] storage list) {
        return _layout().signers;
    }

    function _layout() private pure returns (Layout storage layout) {
        assembly ("memory-safe") {
            layout.slot := LAYOUT_SLOT
        }
    }

    function _requireCurrentClaims() private returns (bytes32 sigHash) {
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

    function _setFrameSigners(Signer[] memory list, bytes32 sigHash) private {
        require(list.length != 0, NoSigners());
        for (uint256 i = 0; i < list.length; i++) {
            (address verifier, bytes32 key) = _checkSigner(list, i);
            _requireClaim(i, verifier, key, sigHash);
        }
        _replaceSigners(list);
    }

    function _requireClaim(uint256 index, address frameVerifier, bytes32 frameKey, bytes32 sigHash) private {
        require(_hasClaim(frameVerifier, frameKey, sigHash), MissingClaim(index, frameVerifier, frameKey));
    }

    function _sigHash() internal virtual returns (bytes32) {
        return _instruction(abi.encodePacked(uint8(1), TXPARAM_SIG_HASH));
    }

    function _hasClaim(address verifier, bytes32 key, bytes32 message) internal virtual returns (bool) {
        return _instruction(abi.encodePacked(uint8(3), uint256(uint160(verifier)), key, message)) == bytes32(uint256(1));
    }

    function _allowedScope() internal virtual returns (uint256) {
        bytes32 frame = _instruction(abi.encodePacked(uint8(1), TXPARAM_CURRENT_FRAME_INDEX));
        return uint256(_instruction(abi.encodePacked(uint8(2), FRAMEPARAM_ALLOWED_SCOPE, frame)));
    }

    function _approve(uint256 scope) internal virtual {
        _terminalInstruction(abi.encodePacked(uint8(4), scope));
    }

    function _setSelfDelegate(address delegate) internal virtual {
        _terminalInstruction(abi.encodePacked(uint8(5), uint256(uint160(delegate))));
    }

    function _instruction(bytes memory input) private returns (bytes32) {
        (bool ok, bytes memory output) = frameHelper.delegatecall(input);
        require(ok && output.length == 32, FrameInstructionFailed());
        return abi.decode(output, (bytes32));
    }

    /// @dev APPROVE and SETSELFDELEGATE return no data when they end the helper call. The enclosing frame
    ///      must also succeed for the protocol to retain the approval or pending delegation.
    function _terminalInstruction(bytes memory input) private {
        (bool ok, bytes memory output) = frameHelper.delegatecall(input);
        require(ok && output.length == 0, FrameInstructionFailed());
    }

    receive() external payable virtual {}
}
