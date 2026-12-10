// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TokenCallbackHandler} from "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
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
///
/// @dev    Everything that changes the account is a call of the account to itself, that is a user operation all
///         its signers have signed (`execute` or `executeBatch` with the account as target): its signers, and
///         its code. `execute` and `executeBatch` (BaseAccount) are open to the EntryPoint only.
///
///         An account made by the factory is a proxy (ERC-1967) to this contract, which it can leave for other
///         code by `upgradeToAndCall` (UUPS): that is how an account of today takes what comes later, such as
///         the frame transactions of LeanFrameAccount, at the same address and with the same signers.
///
///         An EOA can also delegate to this contract (EIP-7702) and give itself its signers: it is then the
///         same account at its own address, and changes its code by delegating again.
///
///         The signers are in the account's storage at a location of their own (ERC-7201), which the code that
///         comes later shares.
contract LeanAccount is BaseAccount, TokenCallbackHandler, UUPSUpgradeable {
    struct Signer {
        IVerifier verifier;
        bytes key;
    }

    /// @custom:storage-location erc7201:leanaccount.storage.LeanAccount
    struct Layout {
        Signer[] signers;
    }

    /// @dev keccak256(abi.encode(uint256(keccak256("leanaccount.storage.LeanAccount")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant LAYOUT_SLOT = 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant ADD_SIGNER_TYPEHASH = keccak256("AddSigner(address verifier,bytes key)");

    IEntryPoint private immutable ENTRY_POINT;
    /// @dev This contract, the code the accounts run: it is not an account itself.
    address internal immutable IMPLEMENTATION = address(this);

    event SignerAdded(IVerifier indexed verifier, bytes key);
    event SignerRemoved(IVerifier indexed verifier, bytes key);

    /// @notice The account has its signers already, or this is the implementation.
    error AlreadyInitialized();
    /// @notice The signers are given to a proxy as it is made, and to an EOA by itself.
    error NotInitializer();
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

    /// @notice Gives an account its signers, once. A proxy takes them as it is made (the factory passes them to
    ///         its constructor, and its address is that of these signers); an EOA that has delegated to this
    ///         contract gives them to itself, by a transaction of its ECDSA key to itself.
    function initialize(Signer[] calldata signers_) external {
        Signer[] storage list = _signers();
        require(address(this) != IMPLEMENTATION && list.length == 0, AlreadyInitialized());
        // an account under construction has no code yet
        require(msg.sender == address(this) || address(this).code.length == 0, NotInitializer());
        checkSigners(signers_);
        for (uint256 i = 0; i < signers_.length; i++) {
            list.push(signers_[i]);
            emit SignerAdded(signers_[i].verifier, signers_[i].key);
        }
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return ENTRY_POINT;
    }

    /// @notice The signers, in the order of their signatures.
    function signers() external view returns (Signer[] memory) {
        return _signers();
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

    /// @notice Adds a signer, at the end of the list: from then on a transaction needs its signature too.
    /// @param  proof A signature of `addSignerHash(verifier, key)` under `key`. It shows that the key signs with
    ///         this verifier: a signer whose signatures never verify would lock the account for good, since
    ///         removing it takes a transaction it has signed.
    function addSigner(IVerifier verifier, bytes calldata key, bytes calldata proof) external {
        require(msg.sender == address(this), NotSelf());
        _checkSigner(verifier, key);
        (bool found,) = _find(verifier, key);
        require(!found, DuplicateSigner(verifier, key));
        require(verifier.verify(key, addSignerHash(verifier, key), proof), InvalidProof());
        _signers().push(Signer({verifier: verifier, key: key}));
        emit SignerAdded(verifier, key);
    }

    /// @notice Removes a signer; the others keep their order. The last signer cannot be removed.
    function removeSigner(IVerifier verifier, bytes calldata key) external {
        require(msg.sender == address(this), NotSelf());
        (bool found, uint256 index) = _find(verifier, key);
        require(found, UnknownSigner(verifier, key));
        Signer[] storage list = _signers();
        uint256 last = list.length - 1;
        require(last != 0, NoSigners());
        for (uint256 i = index; i < last; i++) {
            list[i] = list[i + 1];
        }
        list.pop();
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

    // ------------------------------------------------------------------ the code, by the account itself

    /// @dev `upgradeToAndCall(newImplementation, data)` (UUPSUpgradeable) changes the code a proxy runs. It is for
    ///      the account itself, and takes only a contract that declares itself an implementation of such a proxy
    ///      (`proxiableUUID`): the signers stay, since the new code finds them where this one keeps them. An EOA
    ///      has no proxy to upgrade: it delegates again.
    function _authorizeUpgrade(address) internal view override {
        require(msg.sender == address(this), NotSelf());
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
        Signer[] storage list = _signers();
        uint256 count = list.length;
        uint256 at = 0;
        bool valid = true;
        for (uint256 i = 0; i < count; i++) {
            if (signatures.length < at + 2) return SIG_VALIDATION_FAILED;
            uint256 end = at + 2 + uint16(bytes2(signatures[at:at + 2]));
            if (signatures.length < end) return SIG_VALIDATION_FAILED;
            Signer storage signer = list[i];
            if (!signer.verifier.verify(signer.key, userOpHash, signatures[at + 2:end])) valid = false;
            at = end;
        }
        return valid && at == signatures.length ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }

    // ------------------------------------------------------------------

    function _signers() internal view returns (Signer[] storage list) {
        Layout storage layout;
        assembly ("memory-safe") {
            layout.slot := LAYOUT_SLOT
        }
        return layout.signers;
    }

    function _checkSigner(IVerifier verifier, bytes calldata key) private view {
        require(address(verifier).code.length != 0, NotAVerifier(verifier));
        require(verifier.isKey(key), InvalidKey(verifier, key));
    }

    function _find(IVerifier verifier, bytes calldata key) private view returns (bool found, uint256 index) {
        bytes32 keyHash = keccak256(key);
        Signer[] storage list = _signers();
        for (uint256 i = 0; i < list.length; i++) {
            if (address(list[i].verifier) == address(verifier) && keccak256(list[i].key) == keyHash) {
                return (true, i);
            }
        }
    }

    receive() external payable {}
}
