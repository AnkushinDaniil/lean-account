// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title LeanFrameOnlyAccount
/// @notice The part of LeanFrameAccount that frame transactions (EIP-8141) need, and nothing of ERC-4337: no
///         user operations, no EntryPoint, no `execute`, no proxy. An EOA delegates to it. The signers are those
///         of LeanAccount, at the same location, and the rule is the same: every signer. A frame transaction of
///         this account is one of LeanFrameAccount with the same signers:
///
///             one PROOF frame per signer    the claim of its key (`frameClaim`), with a zero message
///             a VERIFY frame                target the account, data `verifyFrame()`
///             SENDER frames                 the calls, made by the protocol as the account
///
///         The signers are given once and do not change here: there is no `addSigner` and no `removeSigner`. An
///         account that wants other signers leaves this code for LeanFrameAccount (`setSelfDelegate`), which
///         finds them where they are.
///
/// @dev    It is written for an EVM that has frame transactions. The instructions of EIP-8141 and EIP-7851 are
///         used as if Solidity had them: they are declared at the end without a body, each standing for the
///         instruction of its name, so the contract is abstract and what it says is read directly. No helper,
///         no DELEGATECALL. Until a compiler emits them, the tests answer them from a model of the transaction.
///
///         This file imports nothing. What it has in common with the rest is written again here, and the tests
///         hold the two together: the type of a signer (LeanAccount.Signer), `frameClaim(bytes)` of
///         IFrameVerifier, and the answers of TokenCallbackHandler.
///
///         `initialize` differs from LeanAccount's in one thing: the transaction must prove the claim of every
///         signer it gives. An EOA comes here by the set-delegate operation of EIP-8141, which ends its ECDSA
///         key at once, so there is no later `setSelfDelegate` at which the signers would be shown to sign.
///
///         Signers that are already in the account's storage, from LeanAccount or LeanFrameAccount, are taken
///         as they are. If one of them has no claim here (it was given under other verifiers than this code is
///         deployed with, and its verifier names none), the account validates nothing: see the README for how
///         to come from LeanFrameAccount without that risk.
abstract contract LeanFrameOnlyAccount {
    /// @notice A signer, as LeanAccount stores it: the verifier of its scheme for user operations, and its key.
    struct Signer {
        address verifier;
        bytes key;
    }

    /// @dev The location of the signers in LeanAccount (ERC-7201, `leanaccount.storage.LeanAccount`).
    bytes32 internal constant LAYOUT_SLOT = 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00;

    /// @dev `ENTRY_POINT` of EIP-8141: the caller of a VERIFY frame.
    address internal constant FRAME_ENTRY_POINT = address(0xaa);
    /// @dev TXPARAM: the signature hash of the transaction, and the index of the frame that runs.
    uint256 internal constant TX_SIG_HASH = 0x08;
    uint256 internal constant TX_CURRENT_FRAME_INDEX = 0x0A;
    /// @dev FRAMEPARAM: the approval the flags of a frame allow.
    uint256 internal constant FRAME_ALLOWED_SCOPE = 0x06;

    /// @dev The two schemes of a default account, as LeanFrameAccount is deployed with them. Their verifiers of
    ///      user operations are never called here: the addresses say which scheme a signer is of.
    address private immutable ECDSA_VERIFIER;
    address private immutable SECP256K1_VERIFIER;
    address private immutable LEAN_SPHINCS_VERIFIER;
    address private immutable LEAN_SPHINCS_PROOF;
    /// @dev This contract, the code the accounts run.
    address private immutable IMPLEMENTATION = address(this);

    event SignerAdded(address indexed verifier, bytes key);
    event SelfDelegated(address indexed delegate);

    /// @notice The account has its signers already.
    error AlreadyInitialized();
    /// @notice An account has at least one signer.
    error NoSigners();
    /// @notice An ECDSA key is an address, 20 bytes.
    error InvalidKey(address verifier, bytes key);
    /// @notice The list has this signer twice.
    error DuplicateSigner(address verifier, bytes key);
    /// @notice The call is not from the account itself.
    error NotSelf();
    /// @notice The caller is not the entry point of frame transactions: this is not a VERIFY frame.
    error NotFrameEntryPoint();
    /// @notice The scheme of this signer has no verifier for frame transactions.
    error NoFrameVerifier(uint256 signer);
    /// @notice The transaction does not prove this signer's claim on its signature hash.
    error MissingClaim(uint256 signer, address frameVerifier, bytes32 frameKey);
    /// @notice The flags of the frame allow no approval.
    error NothingToApprove();
    /// @notice The address is not that of a contract an account can delegate to.
    error InvalidDelegate(address delegate);

    /// @param ecdsaVerifier       the ECDSA verifier of user operations, and
    /// @param secp256k1Verifier   what proves its signatures in a PROOF frame (`SECP256K1_VERIFIER` of EIP-8141)
    /// @param leanSphincsVerifier the leanSphincs verifier of user operations, and
    /// @param leanSphincsProof    what proves its signatures in a PROOF frame
    ///                            (the four of LeanFrameAccount.FrameVerifiers)
    constructor(
        address ecdsaVerifier,
        address secp256k1Verifier,
        address leanSphincsVerifier,
        address leanSphincsProof
    ) {
        ECDSA_VERIFIER = ecdsaVerifier;
        SECP256K1_VERIFIER = secp256k1Verifier;
        LEAN_SPHINCS_VERIFIER = leanSphincsVerifier;
        LEAN_SPHINCS_PROOF = leanSphincsProof;
    }

    /// @notice Gives the account its signers, once: a SENDER frame of the account to itself. The transaction
    ///         proves the claim of each of them on its signature hash, so a key that does not sign is never a
    ///         signer.
    function initialize(Signer[] calldata signers_) external {
        require(msg.sender == address(this), NotSelf());
        Signer[] storage list = _signers();
        require(list.length == 0, AlreadyInitialized());
        for (uint256 i = 0; i < signers_.length; i++) {
            address verifier = signers_[i].verifier;
            bytes calldata key = signers_[i].key;
            require(verifier != ECDSA_VERIFIER || key.length == 20, InvalidKey(verifier, key));
            for (uint256 j = 0; j < i; j++) {
                require(
                    verifier != signers_[j].verifier || keccak256(key) != keccak256(signers_[j].key),
                    DuplicateSigner(verifier, key)
                );
            }
            list.push(signers_[i]);
            emit SignerAdded(verifier, key);
        }
        _requireClaims();
    }

    /// @notice The signers, in the order of LeanAccount.
    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    /// @notice The VERIFY frame of the account: approves what the frame's flags allow (execution, payment or
    ///         both) if the transaction proves the claim of every signer on its signature hash.
    /// @dev    Nothing follows the approval. It writes no storage, and reads the account's alone.
    function verifyFrame() external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        _requireClaims();
        uint256 scope = frameparam(txparam(TX_CURRENT_FRAME_INDEX), FRAME_ALLOWED_SCOPE);
        require(scope != 0, NothingToApprove());
        approve(scope);
    }

    /// @notice The claim that stands for a signature of the signer (`verifier`, `key`) in a frame transaction, as
    ///         in LeanFrameAccount: for the two schemes of a default account it is the one this contract was
    ///         deployed with, and the verifier of another scheme is asked (IFrameVerifier). A zero
    ///         `frameVerifier`: the scheme has none, and no account here takes such a signer.
    function frameClaim(address verifier, bytes memory key)
        public
        view
        returns (address frameVerifier, bytes32 frameKey)
    {
        if (verifier == ECDSA_VERIFIER) {
            // forge-lint: disable-next-line(unsafe-typecast): an ECDSA key is 20 bytes (EcdsaVerifier.isKey)
            return (SECP256K1_VERIFIER, bytes32(uint256(uint160(bytes20(key)))));
        }
        if (verifier == LEAN_SPHINCS_VERIFIER) return (LEAN_SPHINCS_PROOF, keccak256(key));
        (bool ok, bytes memory answer) = verifier.staticcall(abi.encodeWithSignature("frameClaim(bytes)", key));
        if (ok && answer.length == 64) return abi.decode(answer, (address, bytes32));
    }

    /// @notice SETSELFDELEGATE of EIP-7851: the account delegates to `delegate`, with its ECDSA key disabled. It
    ///         is how the account leaves this code, for LeanFrameAccount or any other; the signers stay where
    ///         they are. The code it leaves for must have this instruction too, or the account never changes
    ///         its code again. For an EOA that came by EIP-7702 with the signers LeanAccount gave it, whose
    ///         ECDSA key still works, it is also the end of that key: `implementation()` keeps this code.
    /// @dev    As in LeanFrameAccount, the claims are tested here again. The instruction ends the call, so the
    ///         event comes first.
    function setSelfDelegate(address delegate) external {
        require(msg.sender == address(this), NotSelf());
        _requireClaims();
        // a contract: not nothing, and not a delegation (the code of a contract does not start with 0xef)
        bytes memory code = delegate.code;
        require(code.length != 0 && code[0] != 0xef, InvalidDelegate(delegate));
        emit SelfDelegated(delegate);
        setselfdelegate(delegate);
    }

    /// @notice This contract: what `setSelfDelegate` takes to keep the code.
    function implementation() external view returns (address) {
        return IMPLEMENTATION;
    }

    /// @dev Reverts unless the transaction proves, for every signer, its claim on the signature hash.
    function _requireClaims() private view {
        Signer[] storage list = _signers();
        uint256 count = list.length;
        require(count != 0, NoSigners());
        bytes32 sigHash = bytes32(txparam(TX_SIG_HASH));
        for (uint256 i = 0; i < count; i++) {
            (address frameVerifier, bytes32 frameKey) = frameClaim(list[i].verifier, list[i].key);
            require(frameVerifier != address(0), NoFrameVerifier(i));
            require(hasclaim(frameVerifier, frameKey, sigHash), MissingClaim(i, frameVerifier, frameKey));
        }
    }

    function _signers() private pure returns (Signer[] storage list) {
        assembly ("memory-safe") {
            list.slot := LAYOUT_SLOT
        }
    }

    // ------------------------------------------------------------------ the instructions of EIP-8141 and EIP-7851
    // Each stands for the instruction of its name. Outside a frame transaction those of EIP-8141 halt.

    /// @dev TXPARAM (0xb0): a field of the transaction.
    function txparam(uint256 param) internal view virtual returns (uint256);

    /// @dev FRAMEPARAM (0xb3): a field of one frame.
    function frameparam(uint256 frameIndex, uint256 param) internal view virtual returns (uint256);

    /// @dev HASCLAIM (0xb4): whether a PROOF frame of the transaction proves (verifier, key, message).
    function hasclaim(address verifier, bytes32 key, bytes32 message) internal view virtual returns (bool);

    /// @dev APPROVE (0xaa): approves with this scope, and ends the frame.
    function approve(uint256 scope) internal virtual;

    /// @dev SETSELFDELEGATE (0xa7): the account's code is `0xef0101 || delegate` when the frame ends. It ends the
    ///      call, and halts in an account that is not a delegated EOA.
    function setselfdelegate(address delegate) internal virtual;

    // ------------------------------------------------------------------ what the account receives
    // An account with code is asked before a safe transfer of a token, and answers with the selector asked.

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return 0x150b7a02;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return 0xf23a6e61;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return 0xbc197c81;
    }

    /// @dev ERC-165: itself, ERC-721's receiver and ERC-1155's.
    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 || id == 0x150b7a02 || id == 0x4e2312e0;
    }

    receive() external payable {}
}
