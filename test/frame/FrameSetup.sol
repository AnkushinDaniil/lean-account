// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {Setup} from "../utils/Setup.sol";
import {LeanFrameAccount} from "../../src/frame/LeanFrameAccount.sol";
import {FrameModel, LeanFrameAccountHarness, Secp256k1VerifierModel} from "./FrameModel.sol";

/// An account of frame transactions: its VERIFY frame.
interface IFrameAccount {
    function verifyFrame() external;
}

/// What the tests of frame transactions share. No client has the texts of EIP-8141 and EIP-7851 these are written
/// against, so the transaction is a model (test/frame/FrameModel.sol): the PROOF frames call the real verifiers,
/// the account's code is its own, and only the instructions it executes are answered by the model.
abstract contract FrameSetup is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    address constant FRAME_ENTRY_POINT = address(0xaa);
    uint256 constant APPROVE_PAYMENT = 1;
    uint256 constant APPROVE_EXECUTION = 2;
    uint256 constant APPROVE_EXECUTION_AND_PAYMENT = 3;

    FrameModel model;
    uint256 transactions;
    /// LeanFrameAccount, with its instructions answered by the model.
    LeanFrameAccountHarness frameCode;
    /// LeanFrameAccount itself.
    LeanFrameAccount realFrameCode;

    function setUp() public virtual override {
        super.setUp();
        model = new FrameModel();
        vm.etch(SECP256K1_VERIFIER, address(new Secp256k1VerifierModel()).code);
        frameCode = new LeanFrameAccountHarness(entryPoint, _frameVerifiers(), model);
        realFrameCode = new LeanFrameAccount(entryPoint, _frameVerifiers());
    }

    /// The claims of the two schemes of a default account, as script/DeployFrames.s.sol gives them.
    function _frameVerifiers() internal view returns (LeanFrameAccount.FrameVerifiers memory) {
        return LeanFrameAccount.FrameVerifiers({
            ecdsaVerifier: ecdsaVerifier,
            secp256k1Verifier: SECP256K1_VERIFIER,
            leanSphincsVerifier: leanSphincsVerifier,
            leanSphincsProof: leanSphincsProof
        });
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
        IFrameAccount(account).verifyFrame();
    }

    /// The VERIFY frame of `account` reverts: the transaction is invalid.
    function _verifyReverts(address account, uint256 flags, bytes memory err) internal {
        model.verifyFrame(flags);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(err);
        IFrameAccount(account).verifyFrame();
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
