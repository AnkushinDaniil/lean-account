// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore} from "../../src/IPortableAccountCore.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {AccountBootloader} from "../../src/AccountBootloader.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameModel, LeanAccountHarness} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// Run the bootloader's validation in the new proxy, substituting only the Frame instructions.
contract FrameBootloaderHarness is AccountBootloader {
    FrameModel immutable MODEL;

    constructor(FrameModel model) {
        MODEL = model;
    }

    function _instruction(bytes memory input) internal view override returns (bytes32) {
        return MODEL.instruction(input);
    }

    function _approve(uint256 scope) internal override {
        MODEL.approve(scope);
    }
}

contract FrameBootloaderTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    uint256 constant VERIFY = 1;
    uint256 constant SENDER = 2;
    LeanAccount frames;

    function setUp() public override {
        super.setUp();
        factory = new FrameBootloaderHarness(model);
        frames = new LeanAccountHarness(new IPortableAccountCore.Signer[](0), frameHelper, model);
    }

    function _install(address sender, address destination) private {
        bytes memory data = abi.encodeCall(IPortableAccountCore.migrate, (destination, ""));
        model.thenFrame(SENDER, sender, 0, data);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, data));
        assertEq(LeanAccount(payable(sender)).implementation(), destination);
    }

    function _proveHybrid(address sender, LeanSphincsSigner.Key memory key) private {
        bytes32 digest = _begin(sender);
        _proveEcdsa(aliceKey, 0, digest);
        _proveLeanSphincs(key, 0, digest);
    }

    function _deployBoot(LeanSphincsSigner.Key memory key) private returns (address sender) {
        sender = factory.getAddress(alice, key.pkSeed, key.pkRoot);
        assertEq(sender.code.length, 0);
        _proveHybrid(sender, key);
        model.deployFrame();
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createAccountFrames(alice, key.pkSeed, key.pkRoot), sender);
        assertEq(LeanAccount(payable(sender)).implementation(), address(factory));
    }

    /// PROOF -> DEFAULT deployment -> VERIFY -> SENDER migrate, followed by a rotation and a second migration.
    function test_freshFramesBootAndMigrationTo4337KeepTheLivePolicy() public {
        LeanSphincsSigner.Key memory key = _key("fresh");
        IPortableAccountCore.Signer[] memory initial = _hybridSigners(alice, key);
        vm.deal(factory.getAddress(alice, key.pkSeed, key.pkRoot), 10 ether);
        address sender = _deployBoot(key);
        LeanAccountWith4337 account = LeanAccountWith4337(payable(sender));
        _assertSigners(account, initial);
        _install(sender, address(frames));
        _assertSigners(account, initial);

        // Remove ECDSA through the Frames-only implementation. The address remains tied to the initial keys.
        IPortableAccountCore.Signer[] memory current = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        _proveHybrid(sender, key);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccount.setSigners, (current))));
        _assertSigners(account, current);
        assertEq(factory.getAddress(alice, key.pkSeed, key.pkRoot), sender);

        // Only the current authority is needed to move again and submit an operation through the EntryPoint.
        _proveLeanSphincs(key, 0, _begin(sender));
        _install(sender, address(frameCode));
        _assertSigners(account, current);
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        // The inverse direction uses the same migration calldata and preserves the rotation.
        op = _op(sender, "", abi.encodeCall(IPortableAccountCore.migrate, (address(frames), "")));
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(account.implementation(), address(frames));
        _assertSigners(account, current);
        _proveLeanSphincs(key, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
    }

    function test_bootNeedsAllClaimsAndAllowsRetryAfterFailedSetup() public {
        LeanSphincsSigner.Key memory key = _key("fresh");
        IPortableAccountCore.Signer[] memory signers = _hybridSigners(alice, key);
        address sender = _deployBoot(key);
        LeanAccount account = LeanAccount(payable(sender));
        vm.deal(sender, 10 ether);

        _proveEcdsa(aliceKey, 0, _begin(sender));
        model.thenFrame(SENDER, sender, 0, abi.encodeCall(IPortableAccountCore.migrate, (address(frames), "")));
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, leanSphincsProof, keccak256(signers[1].key)));
        assertFalse(model.senderApproved());

        _proveHybrid(sender, key);
        bytes memory init = abi.encodeCall(LeanAccount.initialize, (signers));
        bytes memory data = abi.encodeCall(IPortableAccountCore.migrate, (address(frames), init));
        model.thenFrame(SENDER, sender, 0, data);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertFalse(_senderFrame(sender, 0, data));
        assertEq(account.implementation(), address(factory));
        _assertSigners(account, signers);

        _proveHybrid(sender, key);
        _install(sender, address(frames));
        _assertSigners(account, signers);
    }

    /// Keep CREATE2 and signer writes outside the validation prefix. An unrelated account pays
    /// for deployment in a DEFAULT frame after approval. Only the two owners can install the wallet.
    function test_existingPayerCanPredeployWithoutChoosingTheWallet() public {
        LeanSphincsSigner.Key memory key = _key("predeploy");
        address sender = factory.getAddress(alice, key.pkSeed, key.pkRoot);
        (address payerKey, uint256 secret) = makeAddrAndKey("independent payer");
        IPortableAccountCore.Signer[] memory list = new IPortableAccountCore.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(payerKey));
        address payer = address(new LeanAccountHarness(list, frameHelper, model));
        vm.deal(payer, 1 ether);
        _proveEcdsa(secret, 0, _begin(payer));
        _verify(payer, APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(model.payer(), payer);
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(factory.createAccountFrames(alice, key.pkSeed, key.pkRoot), sender);
        LeanAccount account = LeanAccount(payable(sender));
        assertEq(account.implementation(), address(factory));
        _assertSigners(account, _hybridSigners(alice, key));
        assertFalse(_senderFrame(sender, 0, abi.encodeCall(IPortableAccountCore.migrate, (address(frames), ""))));

        vm.deal(sender, 1 ether);
        _proveHybrid(sender, key);
        _install(sender, address(frames));
        _assertSigners(account, _hybridSigners(alice, key));
    }

    /// The sender can delegate payment to a separate VERIFY frame on its first transaction.
    function test_freshAccountBootsWithSeparatePayer() public {
        address sender = _deployBoot(_key("sponsored"));
        // A separate payer controlled by the ECDSA co-signer can reuse its PROOF.
        IPortableAccountCore.Signer[] memory payerKeys = new IPortableAccountCore.Signer[](1);
        payerKeys[0] = _signer(ecdsaVerifier, aliceBytes);
        address sponsor = address(new LeanAccountHarness(payerKeys, frameHelper, model));
        vm.deal(sponsor, 1 ether);
        bytes memory data = abi.encodeCall(IPortableAccountCore.migrate, (address(implementation), ""));
        model.thenFrame(VERIFY, sponsor, 0, "");
        model.thenFrame(SENDER, sender, 0, data);
        _verify(sender, APPROVE_EXECUTION);
        assertEq(model.payer(), address(0));
        _verify(sponsor, APPROVE_PAYMENT);
        assertTrue(_senderFrame(sender, 0, data));
        assertEq(model.payer(), sponsor);
        assertEq(sender.balance, 0);
        assertEq(LeanAccount(payable(sender)).implementation(), address(implementation));
    }

    function test_bootApprovesOnlyOneMigrationToSelf() public {
        LeanSphincsSigner.Key memory key = _key("fresh");
        address sender = _deployBoot(key);
        bytes memory data = abi.encodeCall(IPortableAccountCore.migrate, (address(frames), ""));
        bytes4 err = AccountBootloader.InvalidBootFrame.selector;

        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, err);
        _verifyReverts(sender, APPROVE_EXECUTION, err);
        _verifyReverts(sender, APPROVE_PAYMENT, err);

        _proveHybrid(sender, key);
        model.thenFrame(SENDER, sender, 0, data);
        model.thenFrame(SENDER, recipient, 0, "");
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, err);

        _proveHybrid(sender, key);
        model.thenFrame(SENDER, recipient, 0, data);
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, err);

        _proveHybrid(sender, key);
        model.thenFrame(SENDER, sender, 1, data);
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, err);

        _proveHybrid(sender, key);
        model.thenFrame(SENDER, sender, 0, abi.encodeCall(IPortableAccountCore.signers, ()));
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, err);

        _proveHybrid(sender, key);
        model.thenFrame(VERIFY, sender, 0, data);
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, err);

        _proveHybrid(sender, key);
        model.thenFrame(SENDER, recipient, 0, "");
        model.thenFrame(SENDER, sender, 0, data);
        _verifyReverts(sender, APPROVE_EXECUTION, err);
        assertFalse(model.senderApproved());
    }
}
