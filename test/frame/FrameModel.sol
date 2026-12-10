// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanFrameAccount} from "../../src/frame/LeanFrameAccount.sol";

/// @notice A model of one frame transaction: as much of EIP-8141 and EIP-7851 (ethereum/EIPs master 7dbd3287) as
///         a LeanFrameAccount sees. It runs the PROOF frames as the protocol does (the verifier is called on
///         `key || msg || proof`, and the claim holds if the call succeeds), answers HASCLAIM, and applies the
///         rules of APPROVE. No client has that text yet: this is what stands for one in the tests.
/// @dev    It is not the protocol. The signature hash is a value the test gives, not the hash of an encoded
///         transaction, and a verifier is called by STATICCALL, without the other limits of the pure context
///         (test/frame/LeanSphincsProof.t.sol checks those on the verifier's code).
contract FrameModel {
    uint256 constant APPROVE_PAYMENT = 1;
    uint256 constant APPROVE_EXECUTION = 2;

    uint256 transaction;
    bool inTransaction;
    address public sender;
    bytes32 public sigHash;
    mapping(bytes32 => bool) claims;

    /// The approval scope in the flags of the VERIFY frame that runs.
    uint256 public allowedScope;
    bool public senderApproved;
    address public payer;

    /// The transaction is invalid.
    error Invalid(string why);
    /// APPROVE reverts.
    error ApproveReverts(string why);

    function begin(address sender_, bytes32 sigHash_) external {
        transaction++;
        (sender, sigHash) = (sender_, sigHash_);
        inTransaction = true;
        (allowedScope, senderApproved, payer) = (0, false, address(0));
    }

    /// A PROOF frame. A zero `message` stands for the signature hash.
    function proofFrame(address verifier, bytes32 key, bytes32 message, bytes calldata proof) external {
        require(key != 0, Invalid("the key of a claim is not zero"));
        if (message == 0) message = sigHash;
        require(verifier.code.length != 0, Invalid("an account without code is not a verifier"));
        (bool holds,) = verifier.staticcall(abi.encodePacked(key, message, proof));
        require(holds, Invalid("a claim does not hold"));
        claims[keccak256(abi.encode(transaction, verifier, key, message))] = true;
    }

    /// The flags of the VERIFY frame about to run.
    function verifyFrame(uint256 flags) external {
        allowedScope = flags & 3;
    }

    /// HASCLAIM.
    function hasClaim(address verifier, bytes32 key, bytes32 message) external view returns (bool) {
        return claims[keccak256(abi.encode(transaction, verifier, key, message))];
    }

    /// SETSELFDELEGATE of EIP-7851, by the account (the caller): records the delegation the account will have when
    /// the frame ends, with ECDSA disabled, and pushes 1; a zero address changes nothing, and pushes 0. (The
    /// protocol also halts in a static context and in an account that is not a delegated EOA: not modelled.)
    mapping(address => address) public pendingDelegate;

    function setSelfDelegate(address delegate) external returns (bool) {
        require(inTransaction, Invalid("SETSELFDELEGATE outside a transaction of the model"));
        if (delegate == address(0) || refuseDelegation) return false;
        pendingDelegate[msg.sender] = delegate;
        return true;
    }

    /// For the tests: SETSELFDELEGATE pushes 0 whatever the address.
    bool public refuseDelegation;

    function setRefuseDelegation(bool refuse) external {
        refuseDelegation = refuse;
    }

    /// APPROVE, by the account that runs the frame (the caller: the frame's target).
    function approve(uint256 scope) external {
        address target = msg.sender;
        require(scope != 0 && scope & ~allowedScope == 0, ApproveReverts("the frame's flags do not allow this scope"));
        if (scope & APPROVE_EXECUTION != 0) {
            require(!senderApproved, ApproveReverts("the sender has approved already"));
            require(target == sender, ApproveReverts("only the sender approves execution"));
        }
        if (scope & APPROVE_PAYMENT != 0) {
            require(payer == address(0), ApproveReverts("a payer has approved already"));
            require(senderApproved || scope & APPROVE_EXECUTION != 0, ApproveReverts("the sender has not approved"));
            payer = target;
        }
        if (scope & APPROVE_EXECUTION != 0) senderApproved = true;
    }
}

/// @notice LeanFrameAccount with its instructions of EIP-8141 and EIP-7851 answered by a FrameModel. Everything
///         else is the contract's own code.
contract LeanFrameAccountHarness is LeanFrameAccount {
    FrameModel immutable MODEL;

    constructor(IEntryPoint entryPoint_, FrameVerifiers memory verifiers, FrameModel model)
        LeanFrameAccount(entryPoint_, verifiers)
    {
        MODEL = model;
    }

    function _sigHash() internal view override returns (bytes32) {
        return MODEL.sigHash();
    }

    function _hasClaim(address verifier, bytes32 key, bytes32 message) internal view override returns (bool) {
        return MODEL.hasClaim(verifier, key, message);
    }

    function _allowedScope() internal view override returns (uint256) {
        return MODEL.allowedScope();
    }

    function _approve(uint256 scope) internal override {
        MODEL.approve(scope);
    }

    function _setSelfDelegate(address delegate) internal override returns (bool) {
        return MODEL.setSelfDelegate(delegate);
    }
}

/// @notice `SECP256K1_VERIFIER` of EIP-8141, as its `secp256k1_verifier` defines it: the input is
///         `key (32 bytes) || msg (32) || v (1) || r (32) || s (32)`, v the recovery id, 0 or 1, r and s canonical
///         with s in the lower half, and the key the signer's address in a word. The protocol evaluates it
///         natively in a PROOF frame, and it halts on any other call; here it is a contract that reverts when
///         the signature is not valid, for the model to call.
contract Secp256k1VerifierModel {
    uint256 constant N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;

    fallback() external {
        require(msg.data.length == 129);
        bytes32 key = bytes32(msg.data[0:32]);
        bytes32 message = bytes32(msg.data[32:64]);
        uint8 v = uint8(msg.data[64]);
        uint256 r = uint256(bytes32(msg.data[65:97]));
        uint256 s = uint256(bytes32(msg.data[97:129]));
        require(v <= 1 && 0 < r && r < N && 0 < s && s <= N / 2);
        address signer = ecrecover(message, v + 27, bytes32(r), bytes32(s));
        require(signer != address(0) && key == bytes32(uint256(uint160(signer))));
    }
}
