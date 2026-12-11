// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/// @title LeanBunkerAccount
/// @notice SimpleAccount (EntryPoint v0.9) with a rotating set of signing keys instead of one owner (Bunker Mode).
///
///         Differences from account-abstraction v0.9.0 SimpleAccount:
///         1. `owner` is a three-state key mapping (never / active / retired) in ERC-7201 storage.
///         2. Every authenticated UserOperation must call `rotateAndExecute(next, calls)`. During *validation* the
///            signing key is retired and `next` is authorised. Execution never repeats the rotation, so an execution
///            revert cannot undo it. Validation does nothing else: validation handles the security consequences of
///            signing, execution handles account management.
///         3. The signature is a plain 65-byte ECDSA signature over the standard EntryPoint `userOpHash`
///            (EIP-712), or over its EIP-191 `personal_sign` wrapping (Safe's `v + 4` convention).
///            `userOpHash` commits to `callData`, hence to `next` and `calls`: no extra digest exists.
///         4. Execution is not authorised by any key directly: `execute`/`executeBatch` are callable only by the
///            account itself, i.e. from inside an authenticated `rotateAndExecute`.
///         5. ERC-1271 accepts only hashes registered through an authenticated execution; it never recovers a key.
///         6. Further keys are retired by the self-only `retireKeys`, and added by the self-only `addKeys`, ordinary calls inside `calls`.
///
///         Retired is terminal: such an address can never be authorised again while this storage layout is used.
///         `retireKeys` is execution-time: it is undone if the execution reverts, and it does not affect an operation of
///         the same bundle that already passed validation (see the README). Retiring every active key, including
///         the just-authorised `next`, leaves the account without a signing key; wallets must not construct such calls.
contract LeanBunkerAccount is BaseAccount, TokenCallbackHandler, UUPSUpgradeable, Initializable, IERC1271 {
    uint8 internal constant KEY_NEVER = 0;
    uint8 internal constant KEY_ACTIVE = 1;
    uint8 internal constant KEY_RETIRED = 2;

    /// @custom:storage-location erc7201:bunker.storage.Account
    struct AccountStorage {
        mapping(address => uint8) keys;
        mapping(bytes32 => bool) signed;
    }

    // keccak256(abi.encode(uint256(keccak256("bunker.storage.Account")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant ACCOUNT_STORAGE_LOCATION =
        0x0f2bcd2587afdbd855ad533b9b25471ecbec1fcf7a330f019d0cc94645445f00;

    IEntryPoint private immutable ENTRY_POINT;

    event KeyAuthorized(address indexed key);
    event KeyRetired(address indexed key);
    event HashSigned(bytes32 indexed hash);

    error NotSelf(address caller);
    /// @dev The operation is not a well-formed `rotateAndExecute` call (wrong selector or truncated head). A dirty address word is
    ///      rejected by the standard ABI decoder instead (plain revert, no custom error).
    ///      Distinct from an authentication failure, which returns SIG_VALIDATION_FAILED.
    error MalformedOperation();
    error NoInitialKeys();
    /// @dev A key to authorise is the zero address or not in state 0 (active or retired). Used by `initialize` and `addKeys`.
    error InvalidKey(address key);

    modifier onlySelf() {
        if (msg.sender != address(this)) revert NotSelf(msg.sender);
        _;
    }

    constructor(IEntryPoint entryPoint_) {
        ENTRY_POINT = entryPoint_;
        _disableInitializers();
    }

    function entryPoint() public view virtual override returns (IEntryPoint) {
        return ENTRY_POINT;
    }

    /// @notice Authorise the initial signing keys (typically a rotating key and an emergency key). Once per proxy.
    function initialize(address[] calldata initialKeys) external initializer {
        if (initialKeys.length == 0) revert NoInitialKeys();
        _authorizeKeys(initialKeys);
    }

    /// @dev 0 -> 1 for each address; zero address, active and retired keys revert. Shared by `initialize` and `addKeys`.
    function _authorizeKeys(address[] calldata keys_) private {
        AccountStorage storage s = _store();
        for (uint256 i; i < keys_.length; ++i) {
            address k = keys_[i];
            // forge-lint: disable-next-line(require-revert-in-loop)
            if (k == address(0) || s.keys[k] != KEY_NEVER) revert InvalidKey(k);
            s.keys[k] = KEY_ACTIVE;
            emit KeyAuthorized(k);
        }
    }

    // ------------------------------------------------------------------------------------------ views

    /// @notice 0 never authorised, 1 currently authorised, 2 permanently retired.
    function keys(address key) public view returns (uint8) {
        return _store().keys[key];
    }

    function signed(bytes32 hash) public view returns (bool) {
        return _store().signed[hash];
    }

    // ------------------------------------------------------------------------------------------ funds

    receive() external payable {}

    function getDeposit() public view returns (uint256) {
        return entryPoint().balanceOf(address(this));
    }

    function addDeposit() public payable {
        entryPoint().depositTo{value: msg.value}(address(this));
    }

    // ------------------------------------------------------------------------------------------ execution

    /// @notice The only execution entry point of a UserOperation. `next` is consumed by validation
    ///         (`_validateSignature` reads the first argument of this very calldata) and deliberately ignored here: the
    ///         rotation has already happened. `calls` is a standard BaseAccount batch (a single call is a batch of one).
    function rotateAndExecute(address, Call[] calldata calls) external {
        _requireFromEntryPoint();
        this.executeBatch(calls);
    }

    /// @dev No key and no EntryPoint can call `execute`/`executeBatch` directly; only the account itself can,
    ///      from inside `rotateAndExecute` (or a nested self-call of an already authenticated execution).
    function _requireForExecute() internal view override {
        if (msg.sender != address(this)) revert NotSelf(msg.sender);
    }

    /// @notice Authorise additional signing keys (0 -> 1). Account management: only through an authenticated execution, undone
    ///         with the execution if it reverts. Reverts on the zero address and on any key that is active or retired (state 2 is never left).
    ///         Whether a state-0 key is safe to authorise (its public key may already be exposed) is a wallet-level check.
    function addKeys(address[] calldata signers) external onlySelf {
        _authorizeKeys(signers);
    }

    /// @notice Permanently retire keys (0 -> 2, 1 -> 2, 2 -> 2). Account management: only through an authenticated
    ///         execution. Not atomic with the rotation: if the execution reverts, so does this.
    function retireKeys(address[] calldata signers) external onlySelf {
        AccountStorage storage s = _store();
        for (uint256 i; i < signers.length; ++i) {
            if (s.keys[signers[i]] != KEY_RETIRED) {
                s.keys[signers[i]] = KEY_RETIRED;
                emit KeyRetired(signers[i]);
            }
        }
    }

    // ------------------------------------------------------------------------------------------ validation

    /// @dev Malformed operation structure reverts (`MalformedOperation`, or the ABI decoder's plain revert for a dirty address word); a bad signature, an unauthorised signer or an
    ///      ineligible replacement returns SIG_VALIDATION_FAILED. State changes only after authentication succeeded.
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        override
        returns (uint256)
    {
        address next = _replacementOf(userOp.callData);
        address signer = _recover(userOpHash, userOp.signature);
        if (!_rotationValid(signer, next)) return SIG_VALIDATION_FAILED;
        _rotate(signer, next); // authenticated: only now change signing authority
        return SIG_VALIDATION_SUCCESS;
    }

    /// @dev First argument of `rotateAndExecute(next, calls)`. A static head word at a fixed position: the standard
    ///      decoder of `rotateAndExecute` reads the same word. The `calls` tail is not walked here; a malformed tail
    ///      makes the *execution* revert after the rotation, like any application failure.
    function _replacementOf(bytes calldata d) private pure returns (address) {
        // bytes4(d) is the selector: the first four bytes, on purpose
        // forge-lint: disable-next-line(unsafe-typecast)
        if (d.length < 4 + 0x40 || bytes4(d) != LeanBunkerAccount.rotateAndExecute.selector) {
            revert MalformedOperation();
        }
        // the standard ABI decoder rejects a word with non-zero upper 96 bits (plain revert, no custom error)
        return abi.decode(d[4:36], (address));
    }

    /// @dev Signature types (Safe convention): v = 27/28 signs `hash` itself (EIP-712 typed data); v = 31/32 signs
    ///      the EIP-191 `personal_sign` wrapping of the 32-byte `hash`. Anything else, a high `s` or a non-65-byte
    ///      signature yields address(0).
    function _recover(bytes32 hash, bytes calldata signature) internal pure returns (address) {
        if (signature.length != 65) return address(0);
        uint8 v = uint8(signature[64]);
        if (v == 31 || v == 32) {
            hash = MessageHashUtils.toEthSignedMessageHash(hash);
            v -= 4;
        } else if (v != 27 && v != 28) {
            return address(0);
        }
        (address signer, ECDSA.RecoverError err,) =
            ECDSA.tryRecover(hash, v, bytes32(signature[0:32]), bytes32(signature[32:64]));
        return err == ECDSA.RecoverError.NoError ? signer : address(0);
    }

    /// @dev Read-only rules of a rotation: the signer is active and `next` is non-zero and was never used.
    function _rotationValid(address signer, address next) internal view returns (bool) {
        AccountStorage storage s = _store();
        return s.keys[signer] == KEY_ACTIVE && next != address(0) && s.keys[next] == KEY_NEVER;
    }

    /// @dev Retire the signer, authorise `next`.
    function _rotate(address signer, address next) internal {
        AccountStorage storage s = _store();
        s.keys[signer] = KEY_RETIRED;
        emit KeyRetired(signer);
        s.keys[next] = KEY_ACTIVE;
        emit KeyAuthorized(next);
    }

    // ------------------------------------------------------------------------------------------ ERC-1271, upgrades

    /// @notice Register a hash for ERC-1271. Only through an authenticated execution.
    function addSignedHash(bytes32 hash) external onlySelf {
        _store().signed[hash] = true;
        emit HashSigned(hash);
    }

    /// @dev Registered hashes only; the `signature` argument is ignored. A rotating key never signs off-chain messages.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        return _store().signed[hash] ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }

    /// @dev Upgrades go through UUPS `upgradeToAndCall`, called by the account itself from an authenticated execution.
    function _authorizeUpgrade(address) internal view override onlySelf {}

    function _store() internal pure returns (AccountStorage storage s) {
        bytes32 slot = ACCOUNT_STORAGE_LOCATION;
        assembly {
            s.slot := slot
        }
    }
}
