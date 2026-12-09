// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {IVerifier} from "./IVerifier.sol";

/// @title LeanAccount
/// @notice An ERC-4337 account with a list of signers, each a key and the verifier of its scheme. A user
///         operation is valid when every signer has signed its hash: its `signature` is, for each signer in the
///         order of the list,
///
///             length (2 bytes, big-endian) || signature
///
///         and nothing else. By default (LeanAccountFactory.hybridSigners) the signers are an ECDSA key then a
///         leanSphincs key: the operation needs both signatures, so it holds as long as one of the two schemes
///         does. Removing the ECDSA signer leaves a post-quantum account; any scheme with an IVerifier can be
///         added.
/// @dev    The list changes only by a call of the account to itself, that is by a user operation all its
///         signers have signed (`execute` or `executeBatch` with the account as target). An account is a
///         minimal proxy (ERC-1167) to this contract, made and initialized by the factory: it cannot be
///         upgraded. `execute` and `executeBatch` (BaseAccount) are open to the EntryPoint only.
contract LeanAccount is BaseAccount, TokenCallbackHandler {
    struct Signer {
        IVerifier verifier;
        bytes key;
    }

    IEntryPoint private immutable ENTRY_POINT;
    /// @dev This contract, the code the accounts run: it is not an account itself.
    address private immutable IMPLEMENTATION = address(this);

    Signer[] internal _signers;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant ADD_SIGNER_TYPEHASH = keccak256("AddSigner(address verifier,bytes key)");

    event SignerAdded(IVerifier indexed verifier, bytes key);
    event SignerRemoved(IVerifier indexed verifier, bytes key);

    /// @notice The account has its signers already, or this is the implementation.
    error AlreadyInitialized();
    /// @notice An account has at least one signer.
    error NoSigners();
    /// @notice There is no code at the verifier's address.
    error NotAVerifier(IVerifier verifier);
    /// @notice The verifier does not take this key (`isKey`).
    error InvalidKey(IVerifier verifier, bytes key);
    /// @notice The account has this signer already.
    error DuplicateSigner(IVerifier verifier, bytes key);
    /// @notice The proof is not a signature of `addSignerHash` under the key to add.
    error InvalidProof();
    /// @notice The account has no such signer.
    error UnknownSigner(IVerifier verifier, bytes key);
    /// @notice The call is not from the account itself.
    error NotSelf();

    constructor(IEntryPoint entryPoint_) {
        ENTRY_POINT = entryPoint_;
    }

    /// @notice Gives a new account its signers. The factory calls it in the transaction that makes the account.
    function initialize(Signer[] calldata signers_) external {
        require(address(this) != IMPLEMENTATION && _signers.length == 0, AlreadyInitialized());
        checkSigners(signers_);
        for (uint256 i = 0; i < signers_.length; i++) {
            _signers.push(signers_[i]);
            emit SignerAdded(signers_[i].verifier, signers_[i].key);
        }
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return ENTRY_POINT;
    }

    /// @notice The signers, in the order of their signatures.
    function signers() external view returns (Signer[] memory) {
        return _signers;
    }

    /// @notice Reverts unless `signers_` can be the signers of a new account: at least one, each a key its
    ///         verifier takes, no two the same.
    function checkSigners(Signer[] calldata signers_) public view {
        require(signers_.length != 0, NoSigners());
        for (uint256 i = 0; i < signers_.length; i++) {
            IVerifier verifier = signers_[i].verifier;
            bytes calldata key = signers_[i].key;
            _checkSigner(verifier, key);
            for (uint256 j = 0; j < i; j++) {
                require(
                    address(verifier) != address(signers_[j].verifier) || keccak256(key) != keccak256(signers_[j].key),
                    DuplicateSigner(verifier, key)
                );
            }
        }
    }

    // ------------------------------------------------------------------ the signers, by the account itself

    /// @notice Adds a signer, at the end of the list: from then on a user operation needs its signature too.
    /// @param  proof A signature of `addSignerHash(verifier, key)` under `key`. It shows that the key signs with
    ///         this verifier: a signer whose signatures never verify would lock the account for good, since
    ///         removing it takes a user operation it has signed.
    function addSigner(IVerifier verifier, bytes calldata key, bytes calldata proof) external {
        require(msg.sender == address(this), NotSelf());
        _checkSigner(verifier, key);
        (bool found,) = _find(verifier, key);
        require(!found, DuplicateSigner(verifier, key));
        require(verifier.verify(key, addSignerHash(verifier, key), proof), InvalidProof());
        _signers.push(Signer({verifier: verifier, key: key}));
        emit SignerAdded(verifier, key);
    }

    /// @notice Removes a signer; the others keep their order. The last signer cannot be removed.
    function removeSigner(IVerifier verifier, bytes calldata key) external {
        require(msg.sender == address(this), NotSelf());
        (bool found, uint256 index) = _find(verifier, key);
        require(found, UnknownSigner(verifier, key));
        uint256 last = _signers.length - 1;
        require(last != 0, NoSigners());
        for (uint256 i = index; i < last; i++) {
            _signers[i] = _signers[i + 1];
        }
        _signers.pop();
        emit SignerRemoved(verifier, key);
    }

    /// @notice What a key signs to be added to this account: the EIP-712 hash of `AddSigner(address verifier,bytes
    ///         key)` in the domain (name "LeanAccount", version "1", this chain, this account).
    function addSignerHash(IVerifier verifier, bytes calldata key) public view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("LeanAccount"), keccak256("1"), block.chainid, address(this))
        );
        bytes32 message = keccak256(abi.encode(ADD_SIGNER_TYPEHASH, verifier, keccak256(key)));
        return keccak256(abi.encodePacked(hex"1901", domain, message));
    }

    // ------------------------------------------------------------------ validation

    /// @dev Every signer is asked, a failure of an earlier one or not, so that a wrong signature of one scheme
    ///      costs what a right one does. Bytes that do not split into one signature per signer fail, and do not
    ///      revert.
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        override
        returns (uint256)
    {
        bytes calldata signatures = userOp.signature;
        uint256 count = _signers.length;
        uint256 at = 0;
        bool valid = true;
        for (uint256 i = 0; i < count; i++) {
            if (signatures.length < at + 2) return SIG_VALIDATION_FAILED;
            uint256 end = at + 2 + uint16(bytes2(signatures[at:at + 2]));
            if (signatures.length < end) return SIG_VALIDATION_FAILED;
            Signer storage signer = _signers[i];
            if (!signer.verifier.verify(signer.key, userOpHash, signatures[at + 2:end])) valid = false;
            at = end;
        }
        return valid && at == signatures.length ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }

    // ------------------------------------------------------------------

    function _checkSigner(IVerifier verifier, bytes calldata key) private view {
        require(address(verifier).code.length != 0, NotAVerifier(verifier));
        require(verifier.isKey(key), InvalidKey(verifier, key));
    }

    function _find(IVerifier verifier, bytes calldata key) private view returns (bool found, uint256 index) {
        bytes32 keyHash = keccak256(key);
        for (uint256 i = 0; i < _signers.length; i++) {
            if (address(_signers[i].verifier) == address(verifier) && keccak256(_signers[i].key) == keyHash) {
                return (true, i);
            }
        }
    }

    receive() external payable {}
}
