// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IFrameVerifier} from "./interfaces/IFrameVerifier.sol";
import {IPortableImplementation} from "./interfaces/IPortableImplementation.sol";
import {SIGNER_STORAGE} from "./interfaces/IPortableAccountCore.sol";
import {IVerifier} from "./interfaces/IVerifier.sol";
import {PortableAccountCore} from "./PortableAccountCore.sol";
import {FrameCode} from "./libraries/FrameCode.sol";
import {SignerValidation} from "./libraries/SignerValidation.sol";

/// Shared Frames and message validation, signer rotation, delegated EOA setup and migration.
abstract contract LeanAccountBase is PortableAccountCore, IPortableImplementation, IERC1271, TokenCallbackHandler {
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant MESSAGE_TYPEHASH =
        keccak256("AccountMessage(address implementation,uint256 updateNonce,bytes32 hash)");

    address internal constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 private constant TXPARAM_SIG_HASH = 0x08;
    uint256 private constant TXPARAM_CURRENT_FRAME_INDEX = 0x0a;
    uint256 private constant FRAMEPARAM_RESOLVED_TARGET = 0x00;
    uint256 private constant FRAMEPARAM_STATUS = 0x05;
    uint256 private constant FRAMEPARAM_ALLOWED_SCOPE = 0x06;

    struct Claim {
        address verifier;
        bytes key;
    }

    address public immutable frameHelper;

    error NotFrameEntryPoint();
    error FrameInstructionFailed();
    error MissingClaim(uint256 signer, address frameVerifier, bytes32 keyHash);
    error NothingToApprove();
    error UpdateFailed();

    constructor(address frameHelper_) {
        require(frameHelper_.codehash == keccak256(FrameCode.FRAME_HELPER_RUNTIME), FrameInstructionFailed());
        frameHelper = frameHelper_;
    }

    /// @notice EIP-712 digest to sign for the application's original ERC-1271 hash.
    /// @dev A rotation or migration invalidates outstanding messages. Any caller may verify them.
    function messageHash(bytes32 hash) public view returns (bytes32) {
        bytes32 message = keccak256(abi.encode(MESSAGE_TYPEHASH, IMPLEMENTATION, updateNonce(), hash));
        return _typedDataHash(address(this), message);
    }

    /// @notice Verify inline ERC-7913 proofs, or exactly 0x01 for native claims over the same digest.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view override returns (bytes4) {
        if (signature.length == 1 && signature[0] == 0x01) {
            try this.validateMessageClaims(hash) returns (bytes4 result) {
                return result;
            } catch {
                return 0xffffffff;
            }
        }
        return SignerValidation.validate(_signers(), signature, messageHash(hash)) == 0
            ? IERC1271.isValidSignature.selector
            : bytes4(0xffffffff);
    }

    /// @dev The static self-call lets ERC-1271 catch unsupported adapters, duplicate claims and missing proofs.
    function validateMessageClaims(bytes32 hash) external view onlySelf returns (bytes4) {
        _requireClaims(_signers(), messageHash(hash));
        return IERC1271.isValidSignature.selector;
    }

    function _typedDataHash(address account, bytes32 message) internal view returns (bytes32) {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("LeanAccount"), keccak256("1"), block.chainid, account));
        return MessageHashUtils.toTypedDataHash(domain, message);
    }

    /// @notice In the same atomic batch as EOA delegation, prove each incoming key in a self-call.
    function initialize(Signer[] calldata initial) external onlySelf {
        _requireUninitialized();
        require(_isDelegated(), NotPortableAccount());
        _setFrameSigners(initial, _sigHash());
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
    function requireUpdateSuccess() external view {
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

    /// @notice Approve execution, payment, or both, as requested by the current frame.
    function verifyFrame() external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        _requireCurrentClaims();
        _approveFrame();
    }

    function _approveFrame() internal {
        uint256 index = _txParam(TXPARAM_CURRENT_FRAME_INDEX);
        uint256 scope = _frameParam(index, FRAMEPARAM_ALLOWED_SCOPE);
        require(scope != 0, NothingToApprove());
        _approve(scope);
    }

    /// @notice Resolve a signer's Frames claim through its verifier. A valid claim has a nonzero verifier and key.
    function frameClaim(IVerifier verifier, bytes memory key)
        public
        view
        returns (address frameVerifier, bytes memory frameKey)
    {
        (bool ok, bytes memory answer) = address(verifier).staticcall(abi.encodeCall(IFrameVerifier.frameClaim, (key)));
        // A 32–64 byte key takes one or two data words after the address, offset and length.
        if (ok && (answer.length == 128 || answer.length == 160)) return abi.decode(answer, (address, bytes));
    }

    function _setInitialSigners(Signer[] memory list) internal {
        _checkSigners(list);
        _replaceSigners(list);
    }

    /// @dev Resolve each adapter once. The claims checked for uniqueness are the ones we authorize.
    function _checkSigners(Signer[] memory list) internal view returns (Claim[] memory claims) {
        require(list.length != 0, NoSigners());
        claims = new Claim[](list.length);
        for (uint256 i; i < list.length; ++i) {
            Signer memory signer = list[i];
            (address verifier, bytes memory key) = _checkKey(signer.verifier, signer.key);
            bytes32 keyHash = keccak256(signer.key);
            bytes32 frameKeyHash = keccak256(key);
            for (uint256 j; j < i; ++j) {
                require(
                    address(signer.verifier) != address(list[j].verifier) || keyHash != keccak256(list[j].key),
                    DuplicateSigner(signer.verifier, signer.key)
                );
                require(
                    verifier != claims[j].verifier || frameKeyHash != keccak256(claims[j].key),
                    DuplicateFrameClaim(verifier, frameKeyHash)
                );
            }
            claims[i] = Claim(verifier, key);
        }
    }

    function _checkKey(IVerifier verifier, bytes memory key)
        internal
        view
        virtual
        returns (address frameVerifier, bytes memory frameKey)
    {
        require(address(verifier).code.length != 0, NotAVerifier(verifier));
        (frameVerifier, frameKey) = frameClaim(verifier, key);
        require(
            frameVerifier != address(0) && frameKey.length >= 32 && frameKey.length <= 64
                && keccak256(frameKey) != keccak256(new bytes(frameKey.length)),
            InvalidKey(verifier, key)
        );
    }

    function _setFrameSigners(Signer[] memory list, bytes32 sigHash) internal {
        _requireClaims(list, sigHash);
        _replaceSigners(list);
    }

    function _requireCurrentClaims() internal view returns (bytes32 sigHash) {
        sigHash = _sigHash();
        _requireClaims(_signers(), sigHash);
    }

    function _requireClaims(Signer[] memory list, bytes32 digest) internal view {
        Claim[] memory claims = _checkSigners(list);
        for (uint256 i; i < claims.length; ++i) {
            Claim memory claim = claims[i];
            require(_hasClaim(claim, digest), MissingClaim(i, claim.verifier, keccak256(claim.key)));
        }
    }

    function _txParam(uint256 param) private view returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(1), param)));
    }

    function _frameParam(uint256 index, uint256 param) private view returns (uint256) {
        return uint256(_instruction(abi.encodePacked(uint8(2), param, index)));
    }

    function _sigHash() internal view returns (bytes32) {
        return bytes32(_txParam(TXPARAM_SIG_HASH));
    }

    function _hasClaim(Claim memory claim, bytes32 digest) private view returns (bool) {
        // HASCLAIM compares the entire resolved claim, including both length bytes.
        // forge-lint: disable-next-line(unsafe-typecast): _checkKey limits the key to 64 bytes.
        uint8 keyLength = uint8(claim.key.length);
        bytes memory input =
            abi.encodePacked(uint8(3), uint256(uint160(claim.verifier)), keyLength, uint8(32), claim.key, digest);
        return _instruction(input) == bytes32(uint256(1));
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

    /// @dev Frame reads halt exceptionally outside Frames. Bound the loss to the helper's gas allowance.
    function _instruction(bytes memory input) internal view virtual returns (bytes32) {
        (bool ok, bytes memory output) = frameHelper.staticcall{gas: 12_000}(input);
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
