// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore as Core} from "../../src/IPortableAccountCore.sol";
import {Bootloader} from "../../src/Bootloader.sol";
import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../../src/LeanAccountWith4337.sol";
import {EcdsaVerifier} from "../../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {LeanAccountHarness} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// Only installed accounts use Frame instructions. The issuer and bootloader run unchanged.
contract FrameBootloaderTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    LeanAccount frames;
    uint256 deadline;

    function setUp() public override {
        super.setUp();
        frames = new LeanAccountHarness(new Core.Signer[](0), frameHelper, model);
        deadline = block.timestamp + 1 hours;
    }

    /// The relay approves execution and payment under its own policy, independent of Alice.
    function _beginRelay() private {
        (address owner, uint256 secret) = makeAddrAndKey("independent relay");
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(owner));
        address relay = address(new LeanAccountHarness(list, frameHelper, model));
        vm.deal(relay, 1 ether);
        _proveEcdsa(secret, 0, _begin(relay));
        _verify(relay, APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(model.payer(), relay);
    }

    function test_existingFrameSenderInstallsTheSignedWalletForAnUnfundedAccount() public {
        LeanSphincsSigner.Key memory key = _key("fresh");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        address sender = issuer.getAddress(initial);
        bytes32 digest = bootloader.migrationHash(sender, address(frames), "", deadline);
        bytes memory signatures = _hybrid(aliceKey, key, digest);

        _beginRelay();
        bytes memory install =
            abi.encodeCall(issuer.createAndMigrate, (initial, address(frames), "", deadline, signatures));
        assertTrue(_senderFrame(address(issuer), 0, install));
        LeanAccount account = LeanAccount(payable(sender));
        assertEq(account.implementation(), address(frames));
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, initial);
        assertEq(sender.balance, 0);

        // A new transaction needs the installed account's own claims, including its PQ proof.
        vm.deal(sender, 1 ether);
        _proveEcdsa(aliceKey, 0, _begin(sender));
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, leanSphincsProof, keccak256(initial[1].key)));
        bytes32 hash = _begin(sender);
        _proveEcdsa(aliceKey, 0, hash);
        _proveLeanSphincs(key, 0, hash);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertEq(model.payer(), sender);
        assertTrue(_senderFrame(recipient, 1 wei, ""));
        assertEq(recipient.balance, 1 wei);
    }

    function test_predeployedProxyCannotApproveFramesAndRelayCannotChooseTheWallet() public {
        LeanSphincsSigner.Key memory key = _key("predeploy");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        address sender = issuer.create(initial);
        LeanAccount account = LeanAccount(payable(sender));
        bytes32 hash = _begin(sender);
        _proveEcdsa(aliceKey, 0, hash);
        _proveLeanSphincs(key, 0, hash);
        _verifyReverts(sender, APPROVE_EXECUTION_AND_PAYMENT, bytes(""));
        assertFalse(model.senderApproved());
        assertEq(model.payer(), address(0));

        bytes32 digest = bootloader.migrationHash(sender, address(frames), "", deadline);
        bytes memory signatures = _hybrid(aliceKey, key, digest);
        _beginRelay();
        assertFalse(_senderFrame(sender, 0, abi.encodeCall(account.migrate, (address(frameCode), ""))));
        bytes memory changed = abi.encodeCall(bootloader.migrateSigned, (address(frameCode), "", deadline, signatures));
        assertFalse(_senderFrame(sender, 0, changed));
        assertEq(account.implementation(), address(bootloader));
        assertEq(account.updateNonce(), 0);

        bytes memory install = abi.encodeCall(bootloader.migrateSigned, (address(frames), "", deadline, signatures));
        assertTrue(_senderFrame(sender, 0, install));
        assertEq(account.implementation(), address(frames));
        _assertSigners(account, initial);
    }

    function test_framesDestinationRejectsTwoVerifiersForOneNativeClaim() public {
        Core.Signer[] memory initial = new Core.Signer[](2);
        initial[0] = _signer(ecdsaVerifier, aliceBytes);
        initial[1] = _signer(new EcdsaVerifier(), aliceBytes);
        address sender = issuer.create(initial);
        bytes32 digest = bootloader.migrationHash(sender, address(frames), "", deadline);
        bytes memory signature = _ecdsa(aliceKey, digest);
        vm.expectRevert(abi.encodeWithSelector(Core.DuplicateFrameClaim.selector, SECP256K1_VERIFIER, aliceWord));
        frames.checkSigners(initial);
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, address(frames)));
        Bootloader(payable(sender)).migrateSigned(address(frames), "", deadline, _pack(signature, signature));
        assertEq(LeanAccount(payable(sender)).implementation(), address(bootloader));
    }

    function test_framesOnlyRotationThenMigrationTo4337AndBackKeepsTheLivePolicy() public {
        LeanSphincsSigner.Key memory key = _key("rotation");
        Core.Signer[] memory initial = _hybridSigners(alice, key);
        address sender = issuer.getAddress(initial);
        bytes32 digest = bootloader.migrationHash(sender, address(frames), "", deadline);
        issuer.createAndMigrate(initial, address(frames), "", deadline, _hybrid(aliceKey, key, digest));
        LeanAccountWith4337 account = LeanAccountWith4337(payable(sender));
        vm.deal(sender, 10 ether);

        // Remove ECDSA through the Frames-only implementation. The address stays tied to the initial keys.
        Core.Signer[] memory current = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes32 hash = _begin(sender);
        _proveEcdsa(aliceKey, 0, hash);
        _proveLeanSphincs(key, 0, hash);
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(LeanAccount.setSigners, (current))));
        _assertSigners(account, current);
        assertEq(issuer.getAddress(initial), sender);

        // Only the current authority is needed to move again and submit an operation through the EntryPoint.
        _proveLeanSphincs(key, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
        assertTrue(_senderFrame(sender, 0, abi.encodeCall(Core.migrate, (address(frameCode), ""))));
        assertEq(account.updateNonce(), 3);
        _assertSigners(account, current);
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);

        // The inverse direction uses the same migration calldata and preserves the rotation.
        op = _op(sender, "", abi.encodeCall(Core.migrate, (address(frames), "")));
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(account.implementation(), address(frames));
        _assertSigners(account, current);
        _proveLeanSphincs(key, 0, _begin(sender));
        _verify(sender, APPROVE_EXECUTION_AND_PAYMENT);
    }
}
