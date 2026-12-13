// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {Setup} from "../utils/Setup.sol";
import {LeanFrameOnlyAccount} from "../../src/frame/LeanFrameOnlyAccount.sol";
import {FrameModel, LeanAccountHarness, Secp256k1VerifierModel} from "./FrameModel.sol";

/// Runs the account and proof verifiers with Frame instructions supplied by the test model.
abstract contract FrameSetup is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    address constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 constant APPROVE_PAYMENT = 1;
    uint256 constant APPROVE_EXECUTION = 2;
    uint256 constant APPROVE_EXECUTION_AND_PAYMENT = 3;

    FrameModel model;
    uint256 transactions;
    /// LeanAccount, with its instructions answered by the model.
    LeanAccountHarness frameCode;
    bytes aliceBytes;
    bytes32 aliceWord;

    function setUp() public virtual override {
        super.setUp();
        model = new FrameModel();
        vm.etch(SECP256K1_VERIFIER, address(new Secp256k1VerifierModel()).code);
        frameCode = new LeanAccountHarness(entryPoint, frameHelper, model);
        aliceBytes = abi.encodePacked(alice);
        aliceWord = bytes32(uint256(uint160(alice)));
    }

    /// Model delegation by running the delegate code in the EOA storage context.
    function _delegate(address code_) internal {
        vm.etch(alice, code_.code);
    }

    /// A frame transaction of Alice with the claims of her ECDSA key (when `ecdsa`) and of `key`.
    function _proved(bool ecdsa, LeanSphincsSigner.Key memory key) internal returns (bytes32 sigHash) {
        sigHash = _begin(alice);
        if (ecdsa) _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
    }

    function _missing(uint256 signer, address verifier, bytes32 key) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(LeanFrameOnlyAccount.MissingClaim.selector, signer, verifier, key);
    }

    /// A new frame transaction of `sender`, and its signature hash.
    function _begin(address sender) internal returns (bytes32 sigHash) {
        sigHash = keccak256(abi.encode("a frame transaction", sender, transactions++));
        model.begin(sender, sigHash);
    }

    /// The PROOF frame of an ECDSA signature of `hash`: the protocol's verifier, the address in a word, and
    /// v || r || s with v the recovery id. A zero message stands for the signature hash.
    function _proveEcdsa(uint256 privateKey, bytes32 message, bytes32 hash) internal {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, hash);
        model.proofFrame(
            SECP256K1_VERIFIER, bytes32(uint256(uint160(vm.addr(privateKey)))), message, abi.encodePacked(v - 27, r, s)
        );
    }

    /// The PROOF frame of a leanSphincs signature of `hash`: the proof verifier, the hash of the public key, and
    /// the public key then the signature.
    function _proveLeanSphincs(LeanSphincsSigner.Key memory key, bytes32 message, bytes32 hash) internal {
        bytes memory publicKey = _publicKey(key);
        model.proofFrame(
            leanSphincsProof, keccak256(publicKey), message, abi.encodePacked(publicKey, key.sign(hash, 0))
        );
    }

    /// The VERIFY frame of `account`, with these flags.
    function _verify(address account, uint256 flags) internal {
        model.verifyFrame(flags);
        vm.prank(FRAME_ENTRY_POINT);
        LeanFrameOnlyAccount(payable(account)).verifyFrame();
    }

    /// The VERIFY frame of `account` reverts: the transaction is invalid.
    function _verifyReverts(address account, uint256 flags, bytes memory err) internal {
        model.verifyFrame(flags);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(err);
        LeanFrameOnlyAccount(payable(account)).verifyFrame();
    }

    function _verifyReverts(address account, uint256 flags, bytes4 err) internal {
        _verifyReverts(account, flags, abi.encodeWithSelector(err));
    }

    /// A SENDER frame: a call by the protocol as the sender, which must have approved.
    function _senderFrame(address target, uint256 value, bytes memory data) internal returns (bool ok) {
        require(model.senderApproved() && model.payer() != address(0), "not approved");
        vm.prank(model.sender());
        (ok,) = target.call{value: value}(data);
    }
}
