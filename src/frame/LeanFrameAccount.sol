// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {IVerifier} from "../IVerifier.sol";
import {LeanAccount} from "../LeanAccount.sol";
import {FrameCode} from "./FrameCode.sol";
import {IFrameVerifier} from "./IFrameVerifier.sol";

/// @title LeanFrameAccount
/// @notice LeanAccount, and what comes after ERC-4337: the validation of frame transactions (EIP-8141) by the
///         same signers, and for an EOA the end of its ECDSA key (EIP-7851). It adds no storage and takes
///         nothing away. An account of LeanAccount becomes one of these by `upgradeToAndCall`, an EOA by
///         delegating to this contract; either keeps its signers.
///
///         In a frame transaction a signature is not handed to the account. It is the proof of a PROOF frame,
///         which the protocol has checked by the scheme's verifier before any other frame runs, and of which the
///         account sees only the claim: (verifier, key, message). A frame transaction of this account has
///
///             one PROOF frame per signer    the claim of its key (`frameClaim`), with a zero message, which
///                                           stands for the transaction's signature hash
///             a VERIFY frame                target the account, data `verifyFrame()`
///             SENDER frames                 the calls, made by the protocol as the account
///
///         `verifyFrame` approves when the transaction has, for every signer, its claim on the signature hash.
///         That hash covers every frame, so the signers have signed the whole transaction. The rule is the one
///         of user operations: every signer, and nothing else.
///
///         The signers change as before, by a call of the account to itself: here a SENDER frame whose target is
///         the account, with `addSigner` or `removeSigner` as its data.
///
/// @dev    Written against ethereum/EIPs master 7dbd3287 (2026-12-10), for EIP-8141 and EIP-7851, and run on no
///         client: none has those texts. The tests run this contract with its instructions answered by a model
///         of the transaction (test/frame), and run the code of the helper below instruction by instruction.
///
///         Solidity cannot emit those instructions. They are in yul/FrameHelper.yul, one per call, which this
///         contract deploys once and reaches by DELEGATECALL, so that ADDRESS is the account. Outside a frame
///         transaction they halt: `verifyFrame` and `setSelfDelegate` revert, and nothing else depends on them.
contract LeanFrameAccount is LeanAccount {
    /// @notice The claims of the two schemes of a default account. The verifiers of user operations do not know
    ///         frame transactions: this contract knows what stands for their signatures there.
    struct FrameVerifiers {
        /// The ECDSA verifier of user operations; its signatures are proved by the protocol's `secp256k1Verifier`
        /// (`SECP256K1_VERIFIER` of EIP-8141, `0x81a1` there, a provisional assignment), whose key is the address
        /// in a word and whose proof is `v || r || s`, v being 0 or 1.
        IVerifier ecdsaVerifier;
        address secp256k1Verifier;
        /// The leanSphincs verifier of user operations; its signatures are proved by `leanSphincsProof`
        /// (yul/LeanSphincsProof.yul), whose key is the Keccak-256 of the public key and whose proof is the
        /// public key, then the signature.
        IVerifier leanSphincsVerifier;
        address leanSphincsProof;
    }

    /// @dev `ENTRY_POINT` of EIP-8141: the caller of a VERIFY frame.
    address internal constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 internal constant TXPARAM_SIG_HASH = 0x08;
    uint256 internal constant TXPARAM_CURRENT_FRAME_INDEX = 0x0A;
    uint256 internal constant FRAMEPARAM_ALLOWED_SCOPE = 0x06;

    IVerifier private immutable ECDSA_VERIFIER;
    address private immutable SECP256K1_VERIFIER;
    IVerifier private immutable LEAN_SPHINCS_VERIFIER;
    address private immutable LEAN_SPHINCS_PROOF;

    /// @notice yul/FrameHelper.yul, deployed with this contract. It is never another address: code reached by
    ///         DELEGATECALL acts as the account.
    address public immutable frameHelper;

    event SelfDelegated(address indexed delegate);

    /// @notice The caller is not the entry point of frame transactions: this is not a VERIFY frame.
    error NotFrameEntryPoint();
    /// @notice An instruction failed: this is not a frame transaction, the protocol refused the approval, or the
    ///         account is not a delegated EOA.
    error FrameInstructionFailed();
    /// @notice The scheme of this signer has no verifier for frame transactions.
    error NoFrameVerifier(uint256 signer);
    /// @notice The transaction does not prove this signer's claim on its signature hash.
    error MissingClaim(uint256 signer, address frameVerifier, bytes32 frameKey);
    /// @notice The flags of the frame allow no approval.
    error NothingToApprove();
    /// @notice The address is not that of a contract an account can delegate to.
    error InvalidDelegate(address delegate);

    constructor(IEntryPoint entryPoint_, FrameVerifiers memory verifiers) LeanAccount(entryPoint_) {
        ECDSA_VERIFIER = verifiers.ecdsaVerifier;
        SECP256K1_VERIFIER = verifiers.secp256k1Verifier;
        LEAN_SPHINCS_VERIFIER = verifiers.leanSphincsVerifier;
        LEAN_SPHINCS_PROOF = verifiers.leanSphincsProof;
        bytes memory code = FrameCode.FRAME_HELPER;
        address helper;
        assembly ("memory-safe") {
            helper := create(0, add(code, 32), mload(code))
        }
        require(helper.code.length != 0, FrameInstructionFailed());
        frameHelper = helper;
    }

    /// @notice The VERIFY frame of the account: approves what the frame's flags allow (execution, payment or
    ///         both) if the transaction proves the claim of every signer on its signature hash.
    /// @dev    Nothing follows the approval. It writes no storage, and reads the account's alone.
    function verifyFrame() external {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        _requireClaims();
        uint256 scope = _allowedScope();
        require(scope != 0, NothingToApprove());
        _approve(scope);
    }

    /// @notice The claim that stands for a signature of the signer (`verifier`, `key`) in a frame transaction: a
    ///         PROOF frame whose verifier is `frameVerifier` and whose key is `frameKey` proves it. For the two
    ///         schemes of a default account it is the one this contract was deployed with; the verifier of
    ///         another scheme is asked (IFrameVerifier). A zero `frameVerifier`: the scheme has none, and an
    ///         account with such a signer validates no frame transaction.
    function frameClaim(IVerifier verifier, bytes memory key)
        public
        view
        returns (address frameVerifier, bytes32 frameKey)
    {
        if (address(verifier) == address(ECDSA_VERIFIER)) {
            // forge-lint: disable-next-line(unsafe-typecast): an ECDSA key is 20 bytes (EcdsaVerifier.isKey)
            return (SECP256K1_VERIFIER, bytes32(uint256(uint160(bytes20(key)))));
        }
        if (address(verifier) == address(LEAN_SPHINCS_VERIFIER)) return (LEAN_SPHINCS_PROOF, keccak256(key));
        (bool ok, bytes memory answer) = address(verifier).staticcall(abi.encodeCall(IFrameVerifier.frameClaim, (key)));
        if (ok && answer.length == 64) return abi.decode(answer, (address, bytes32));
    }

    /// @notice For an EOA that has delegated to this contract: SETSELFDELEGATE of EIP-7851. The account delegates
    ///         to `delegate`, and from the end of this frame the EOA's ECDSA key can no longer send a transaction
    ///         or sign a delegation, which cannot be undone. Until then that key can do both, alone, whatever
    ///         the signers are. To keep this code, `delegate` is `implementation()`; another address changes the
    ///         code of the account, now or later.
    /// @dev    It runs only in a frame transaction that every signer has signed: the claims are tested here
    ///         again, so the signers are shown to sign before the ECDSA key goes, and a transaction of that key
    ///         alone, which has no claims, cannot do it.
    function setSelfDelegate(address delegate) external {
        require(msg.sender == address(this), NotSelf());
        _requireClaims();
        // a contract: not nothing, and not a delegation (the code of a contract does not start with 0xef)
        bytes memory code = delegate.code;
        require(code.length != 0 && code[0] != 0xef, InvalidDelegate(delegate));
        require(_setSelfDelegate(delegate), InvalidDelegate(delegate));
        emit SelfDelegated(delegate);
    }

    /// @notice This contract: what `setSelfDelegate` takes to disable ECDSA and keep the code.
    function implementation() external view returns (address) {
        return IMPLEMENTATION;
    }

    /// @dev Reverts unless the transaction proves, for every signer, its claim on the signature hash.
    function _requireClaims() private {
        Signer[] storage list = _signers();
        uint256 count = list.length;
        require(count != 0, NoSigners());
        bytes32 sigHash = _sigHash();
        for (uint256 i = 0; i < count; i++) {
            (address frameVerifier, bytes32 frameKey) = frameClaim(list[i].verifier, list[i].key);
            require(frameVerifier != address(0), NoFrameVerifier(i));
            require(_hasClaim(frameVerifier, frameKey, sigHash), MissingClaim(i, frameVerifier, frameKey));
        }
    }

    // ------------------------------------------------------------------ the instructions of EIP-8141 and EIP-7851
    // virtual: the tests answer them from a model of the transaction

    /// @dev TXPARAM(0x08): the signature hash of the transaction, which covers all of it but the proofs.
    function _sigHash() internal virtual returns (bytes32) {
        return _instruction(abi.encodePacked(uint8(1), TXPARAM_SIG_HASH));
    }

    /// @dev HASCLAIM: whether a PROOF frame of the transaction proves (verifier, key, message).
    function _hasClaim(address verifier, bytes32 key, bytes32 message) internal virtual returns (bool) {
        return _instruction(abi.encodePacked(uint8(3), uint256(uint160(verifier)), key, message)) == bytes32(uint256(1));
    }

    /// @dev FRAMEPARAM(0x06) of the frame that runs: the approval its flags allow.
    function _allowedScope() internal virtual returns (uint256) {
        bytes32 frame = _instruction(abi.encodePacked(uint8(1), TXPARAM_CURRENT_FRAME_INDEX));
        return uint256(_instruction(abi.encodePacked(uint8(2), FRAMEPARAM_ALLOWED_SCOPE, frame)));
    }

    /// @dev APPROVE(scope). It ends the call of the helper, not this one: nothing may revert after it.
    function _approve(uint256 scope) internal virtual {
        (bool ok,) = frameHelper.delegatecall(abi.encodePacked(uint8(4), scope));
        require(ok, FrameInstructionFailed());
    }

    /// @dev SETSELFDELEGATE(delegate): whether the delegation is recorded. It is written when the frame ends.
    function _setSelfDelegate(address delegate) internal virtual returns (bool) {
        return _instruction(abi.encodePacked(uint8(5), uint256(uint160(delegate)))) == bytes32(uint256(1));
    }

    function _instruction(bytes memory input) private returns (bytes32 word) {
        (bool ok, bytes memory output) = frameHelper.delegatecall(input);
        require(ok && output.length == 32, FrameInstructionFailed());
        // forge-lint: disable-next-line(unsafe-typecast): the output is 32 bytes
        return bytes32(output);
    }
}
