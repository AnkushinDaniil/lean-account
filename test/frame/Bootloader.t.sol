// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore} from "../../src/IPortableAccountCore.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {Bootloader} from "../../src/Bootloader.sol";
import {BootFrames} from "../../src/boot/BootFrames.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {FrameValidation} from "../../src/frame/FrameValidation.sol";
import {EcdsaVerifier} from "../../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {FrameModel, LeanAccountHarness} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// Run the bootloader's validation in the new proxy, substituting only the Frame instructions.
contract FrameBootloaderHarness is Bootloader {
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
    uint256 constant ATOMIC_BATCH_FLAG = 4;
    LeanAccount frames;

    function setUp() public override {
        super.setUp();
        // Preserve the real factory, CREATE2 recipe and implementation address.
        vm.startPrank(address(issuer));
        deployCodeTo("Bootloader.t.sol:FrameBootloaderHarness", abi.encode(model), address(bootloader));
        vm.stopPrank();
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
        assertEq(framesFactory.createAccount(alice, key.pkSeed, key.pkRoot), sender);
        assertEq(LeanAccount(payable(sender)).implementation(), address(bootloader));
    }

    function _deployForSigners(address sender, IPortableAccountCore.Signer[] memory list) private {
        model.deployFrame();
        vm.prank(FRAME_ENTRY_POINT);
        assertEq(framesFactory.createAccountForSigners(list), sender);
        _assertSigners(IPortableAccountCore(sender), list);
    }

    // The guard is read-only. Its failure skips the remaining frame of its atomic batch.
    function _guardedCall(address sender, bytes memory update, bytes memory application) private {
        bytes memory guard = abi.encodeCall(bootloader.requireUpdateSuccess, ());
        model.thenFrame(SENDER, sender, 0, update);
        model.thenFrame(SENDER, address(bootloader), 0, guard, ATOMIC_BATCH_FLAG);
        model.thenFrame(SENDER, address(counter), 0, application);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        bool updated = _senderFrame(sender, 0, update);
        model.beginGuard(updated);
        bool passed = _senderFrame(address(bootloader), 0, guard);
        assertEq(passed, updated);
        if (passed) {
            // Empty calldata reverts at Counter. The other test call increments it.
            assertEq(_senderFrame(address(counter), 0, application), application.length != 0);
        }
    }

    function test_failedBootSkipsApplicationAndSuccessfulRetryRunsIt() public {
        LeanSphincsSigner.Key memory key = _key("guard");
        address sender = _deployBoot(key);
        bytes memory app = abi.encodeCall(counter.increment, ());
        _guardedCall(sender, abi.encodeCall(IPortableAccountCore.migrate, (address(counter), "")), app);
        assertEq(counter.count(), 0);
        assertEq(LeanAccount(payable(sender)).implementation(), address(bootloader));
        assertEq(LeanAccount(payable(sender)).updateNonce(), 0);

        _proveHybrid(sender, key);
        _guardedCall(sender, abi.encodeCall(IPortableAccountCore.migrate, (address(frames), "")), app);
        assertEq(counter.count(), 1);
        assertEq(LeanAccount(payable(sender)).implementation(), address(frames));
    }

    function test_applicationFailurePreservesBootThenRotationAndMigration() public {
        LeanSphincsSigner.Key memory key = _key("guard");
        address sender = _deployBoot(key);
        LeanAccount account = LeanAccount(payable(sender));
        _guardedCall(sender, abi.encodeCall(account.migrate, (address(frames), "")), "");
        assertEq(account.implementation(), address(frames));
        assertEq(account.updateNonce(), 1);

        IPortableAccountCore.Signer[] memory next = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        _proveHybrid(sender, key);
        _guardedCall(sender, abi.encodeCall(account.setSignersAndMigrate, (next, address(frameCode), "")), "");
        assertEq(account.implementation(), address(frameCode));
        assertEq(account.updateNonce(), 3);
        _assertSigners(account, next);
    }

    function _rejectWithApplication(address sender, uint256 snapshot) private {
        model.thenFrame(SENDER, recipient, 0, "");
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, BootFrames.InvalidBootFrame.selector);
        assertTrue(vm.revertToState(snapshot));
    }

    function test_bootRejectsMalformedApplicationBatch() public {
        address sender = _deployBoot(_key("malformed"));
        bytes memory migrate = abi.encodeCall(IPortableAccountCore.migrate, (address(frames), ""));
        bytes memory guard = abi.encodeCall(bootloader.requireUpdateSuccess, ());
        uint256 before = vm.snapshotState();
        model.thenFrame(SENDER, sender, 0, migrate, ATOMIC_BATCH_FLAG);
        model.thenFrame(SENDER, address(bootloader), 0, guard, ATOMIC_BATCH_FLAG);
        _rejectWithApplication(sender, before);

        model.thenFrame(SENDER, sender, 0, migrate);
        uint256 afterUpdate = vm.snapshotState();
        model.thenFrame(SENDER, address(bootloader), 0, guard);
        _rejectWithApplication(sender, afterUpdate);
        model.thenFrame(SENDER, sender, 0, guard, ATOMIC_BATCH_FLAG);
        _rejectWithApplication(sender, afterUpdate);
        model.thenFrame(SENDER, address(bootloader), 1, guard, ATOMIC_BATCH_FLAG);
        _rejectWithApplication(sender, afterUpdate);
        model.thenFrame(SENDER, address(bootloader), 0, hex"deadbeef", ATOMIC_BATCH_FLAG);
        _rejectWithApplication(sender, afterUpdate);
        model.thenFrame(SENDER, address(bootloader), 0, bytes.concat(guard, hex"00"), ATOMIC_BATCH_FLAG);
        _rejectWithApplication(sender, afterUpdate);
        model.thenFrame(0, address(bootloader), 0, guard, ATOMIC_BATCH_FLAG);
        _rejectWithApplication(sender, afterUpdate);
        model.thenFrame(SENDER, address(bootloader), 0, guard, ATOMIC_BATCH_FLAG);
        model.thenFrame(0, recipient, 0, "");
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, BootFrames.InvalidBootFrame.selector);
    }

    function test_genericBootRequiresEveryClaimAndPreservesSignerOrder() public {
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        (address carol, uint256 carolKey) = makeAddrAndKey("carol");
        IPortableAccountCore.Signer[] memory list = new IPortableAccountCore.Signer[](3);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(bob));
        list[1] = _signer(ecdsaVerifier, abi.encodePacked(carol));
        list[2] = _signer(ecdsaVerifier, aliceBytes);
        address sender = factory.getAddressForSigners(list);
        vm.expectRevert(FrameValidation.NotFrameEntryPoint.selector);
        framesFactory.createAccountForSigners(list);

        vm.deal(sender, 1 ether);
        uint256 before = vm.snapshotState();
        bytes32 digest = _begin(sender);
        _proveEcdsa(bobKey, 0, digest);
        _proveEcdsa(carolKey, 0, digest);
        _deployForSigners(sender, list);
        model.thenFrame(SENDER, sender, 0, abi.encodeCall(IPortableAccountCore.migrate, (address(frames), "")));
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, _missing(2, SECP256K1_VERIFIER, aliceWord));
        assertFalse(model.senderApproved());

        // A failed VERIFY invalidates the whole transaction, including its deployment frame.
        assertTrue(vm.revertToState(before));
        digest = _begin(sender);
        _proveEcdsa(aliceKey, 0, digest);
        _proveEcdsa(bobKey, 0, digest);
        _proveEcdsa(carolKey, 0, digest);
        _deployForSigners(sender, list);
        _install(sender, address(frames));
        _assertSigners(IPortableAccountCore(sender), list);
        (list[0], list[1]) = (list[1], list[0]);
        assertNotEq(sender, factory.getAddressForSigners(list));
    }

    function test_genericBootRejectsTwoAdaptersForOneNativeClaim() public {
        IPortableAccountCore.Signer[] memory list = new IPortableAccountCore.Signer[](2);
        list[0] = _signer(ecdsaVerifier, aliceBytes);
        list[1] = _signer(new EcdsaVerifier(), aliceBytes);
        address sender = factory.getAddressForSigners(list);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        _deployForSigners(sender, list);
        model.thenFrame(SENDER, sender, 0, abi.encodeCall(IPortableAccountCore.migrate, (address(frames), "")));
        bytes memory err =
            abi.encodeWithSelector(IPortableAccountCore.DuplicateFrameClaim.selector, SECP256K1_VERIFIER, aliceWord);
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, err);
        assertFalse(model.senderApproved());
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
        assertEq(account.updateNonce(), 1);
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
        assertEq(account.updateNonce(), 3);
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
        assertEq(account.implementation(), address(bootloader));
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
        assertEq(framesFactory.createAccount(alice, key.pkSeed, key.pkRoot), sender);
        LeanAccount account = LeanAccount(payable(sender));
        assertEq(account.implementation(), address(bootloader));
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
        bytes4 err = BootFrames.InvalidBootFrame.selector;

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
