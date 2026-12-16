// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {ERC7913P256Verifier} from "@openzeppelin/contracts/utils/cryptography/verifiers/ERC7913P256Verifier.sol";
import {Factory4337} from "../src/factories/Factory4337.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {IPortableAccountCore} from "../src/IPortableAccountCore.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {FrameValidation} from "../src/frame/FrameValidation.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

contract GenericBootloaderTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function _single() private view returns (IPortableAccountCore.Signer[] memory list) {
        list = new IPortableAccountCore.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
    }

    function _portable() private view returns (bytes memory) {
        return abi.encodeCall(IPortableAccountCore.migrate, (address(implementation), ""));
    }

    function test_genericAndCompactHybridHaveOneAddress() public {
        LeanSphincsSigner.Key memory key = _key("generic");
        IPortableAccountCore.Signer[] memory list = _hybridSigners(alice, key);
        address predicted = factory.getAddress(alice, key.pkSeed, key.pkRoot);
        assertEq(factory.getAddressForSigners(list), predicted);
        vm.expectRevert(Factory4337.NotSenderCreator.selector);
        factory.createAccountForSigners(list);
        vm.expectRevert(FrameValidation.NotFrameEntryPoint.selector);
        framesFactory.createAccountForSigners(list);

        bytes memory init = abi.encodePacked(address(factory), abi.encodeCall(factory.createAccountForSigners, (list)));
        PackedUserOperation memory op = _op(predicted, init, "");
        op.accountGasLimits = bytes32((uint256(499_999) << 128) | 250_000);
        op.preVerificationGas = 450_000;
        vm.deal(predicted, 1 ether);
        bytes memory update = abi.encodePacked(address(implementation));
        bytes32 digest = bootloader.validationUpdateHash(predicted, 0, list, entryPoint.getUserOpHash(op), update);
        op.signature = _updateSignature(update, _hybrid(aliceKey, key, digest));
        assertEq(abi.encode(op).length, 6656);
        assertLe(abi.encode(op).length, 8192);
        _handle(op);
        assertEq(Bootloader(payable(predicted)).implementation(), address(implementation));
        _assertSigners(IPortableAccountCore(predicted), list);

        (list[0], list[1]) = (list[1], list[0]);
        assertNotEq(factory.getAddressForSigners(list), predicted);
        (list[0], list[1]) = (list[1], list[0]);
        list[0].verifier = new EcdsaVerifier();
        assertNotEq(factory.getAddressForSigners(list), predicted);
    }

    function test_pqOnlyCreationWithoutEcdsa() public {
        vm.etch(address(ecdsaVerifier), "");
        LeanSphincsSigner.Key memory key = _key("pq-only");
        IPortableAccountCore.Signer[] memory list = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        address predicted = factory.getAddressForSigners(list);
        bytes memory init = abi.encodePacked(address(factory), abi.encodeCall(factory.createAccountForSigners, (list)));
        PackedUserOperation memory op = _op(predicted, init, "");
        op.accountGasLimits = bytes32((uint256(499_999) << 128) | 250_000);
        op.preVerificationGas = 450_000;
        vm.deal(predicted, 1 ether);
        bytes memory update = abi.encodePacked(address(implementation));
        bytes32 digest = bootloader.validationUpdateHash(predicted, 0, list, entryPoint.getUserOpHash(op), update);
        op.signature = _updateSignature(update, _pack(key.sign(digest, 0)));
        assertLe(abi.encode(op).length, 8192);
        _handle(op);
        assertEq(Bootloader(payable(predicted)).implementation(), address(implementation));
        _assertSigners(IPortableAccountCore(predicted), list);
    }

    function test_genericRegistrationRejectsEmptyInvalidAndDuplicateRecords() public {
        vm.expectRevert(IPortableAccountCore.NoSigners.selector);
        factory.getAddressForSigners(new IPortableAccountCore.Signer[](0));
        IPortableAccountCore.Signer[] memory list = _single();
        list[0].verifier = IVerifier(recipient);
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.NotAVerifier.selector, recipient));
        factory.getAddressForSigners(list);
        list[0] = _signer(new EcdsaVerifier(), "");
        vm.expectPartialRevert(IPortableAccountCore.InvalidKey.selector);
        factory.getAddressForSigners(list);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(address(0)));
        vm.expectPartialRevert(IPortableAccountCore.InvalidKey.selector);
        factory.getAddressForSigners(list);
        list = new IPortableAccountCore.Signer[](2);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        list[1] = list[0];
        vm.expectPartialRevert(IPortableAccountCore.DuplicateSigner.selector);
        factory.getAddressForSigners(list);
        vm.prank(address(0xaa));
        vm.expectPartialRevert(IPortableAccountCore.DuplicateSigner.selector);
        framesFactory.createAccountForSigners(list);
    }

    function test_plainERC7913ValidatesButCannotEnterAnIncompatibleFramesWallet() public {
        vm.etch(address(ecdsaVerifier), "");
        vm.etch(address(leanSphincsVerifier), "");
        Factory4337 generic = new Factory4337(new BootloaderFactory());
        (uint256 x, uint256 y) = vm.publicKeyP256(aliceKey);
        IPortableAccountCore.Signer[] memory list = _single();
        list[0] = _signer(IVerifier(address(new ERC7913P256Verifier())), abi.encode(x, y));
        address predicted = generic.getAddressForSigners(list);
        vm.deal(predicted, 1 ether);
        bytes memory init = abi.encodePacked(address(generic), abi.encodeCall(generic.createAccountForSigners, (list)));
        PackedUserOperation memory op = _op(predicted, init, _portable());
        (bytes32 r, bytes32 s) = vm.signP256(aliceKey, entryPoint.getUserOpHash(op));
        if (uint256(s) > P256.N / 2) s = bytes32(P256.N - uint256(s));
        op.signature = _pack(abi.encode(r, bytes32(0)));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _pack(abi.encode(r, s));
        // The ERC-7913 proof succeeds. Only the destination's native-claim check rejects this key.
        bytes32 hash = entryPoint.getUserOpHash(op);
        vm.expectEmit(address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            hash,
            predicted,
            0,
            abi.encodeWithSelector(IPortableAccountCore.InvalidImplementation.selector, address(implementation))
        );
        _handle(op);
        assertEq(entryPoint.getNonce(predicted, 0), 1);
        assertEq(Bootloader(payable(predicted)).implementation(), address(generic.bootloader()));
        _assertSigners(IPortableAccountCore(predicted), list);
    }

    function test_relayHashMatchesWalletTypedData() public view {
        address proxy = factory.getAddressForSigners(_single());
        bytes memory data = hex"01020304";
        string memory typedData = string.concat(
            '{"primaryType":"Migrate","types":{"EIP712Domain":[',
            '{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Migrate":[{"name":"bootloader","type":"address"},{"name":"relayer","type":"address"},',
            '{"name":"implementation","type":"address"},{"name":"initData","type":"bytes"},{"name":"deadline","type":"uint256"}]},',
            '"domain":{"name":"Bootloader","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(proxy),
            '"},"message":{"bootloader":"',
            vm.toString(address(bootloader)),
            '","relayer":"',
            vm.toString(bundler),
            '","implementation":"',
            vm.toString(address(implementation)),
            '","initData":"',
            vm.toString(data),
            '","deadline":123456789}}'
        );
        assertEq(
            bootloader.migrationHash(proxy, bundler, address(implementation), data, 123456789),
            vm.eip712HashTypedData(typedData)
        );
    }

    function test_directHybridBootWithoutEntryPointOrFrames() public {
        vm.etch(address(entryPoint), "");
        LeanSphincsSigner.Key memory key = _key("relayed");
        IPortableAccountCore.Signer[] memory list = _hybridSigners(alice, key);
        address account = factory.getAddressForSigners(list);
        uint256 deadline = block.timestamp + 1 days;
        address target = address(implementation);
        bytes32 hash = bootloader.migrationHash(account, bundler, target, "", deadline);
        bytes memory signatures = _hybrid(aliceKey, key, hash);

        vm.startPrank(bundler);
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline, _pack(_ecdsa(aliceKey, hash)));
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline, _flipped(signatures, signatures.length - 1, 0));
        assertEq(account.code.length, 0);
        assertEq(issuer.createAndMigrate(list, target, "", deadline, signatures), account);
        assertEq(Bootloader(payable(account)).implementation(), address(implementation));
        _assertSigners(IPortableAccountCore(account), list);
        assertEq(IPortableAccountCore(account).updateNonce(), 1);
        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        issuer.createAndMigrate(list, target, "", deadline, signatures);
        vm.stopPrank();
    }

    function test_relayerBoundToDomainListDeadlineDestinationAndSetup() public {
        IPortableAccountCore.Signer[] memory list = _single();
        address account = factory.getAddressForSigners(list);
        uint256 deadline = block.timestamp + 1 days;
        address target = address(implementation);
        bytes32 hash = bootloader.migrationHash(account, address(this), target, "", deadline);
        bytes memory signatures = _pack(_ecdsa(aliceKey, hash));

        vm.prank(recipient);
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline, signatures);

        uint256 chainId = block.chainid;
        vm.chainId(chainId + 1);
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline, signatures);
        vm.chainId(chainId);

        list[0].verifier = new EcdsaVerifier();
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline, signatures);
        list[0].verifier = ecdsaVerifier;
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline + 1, signatures);
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, recipient, "", deadline, signatures);
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, hex"deadbeef", deadline, signatures);
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline, bytes.concat(signatures, hex"00"));

        vm.warp(deadline + 1);
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline, signatures);
        assertEq(account.code.length, 0);
    }

    function test_canFinishPredeploymentWithSameRelaySignature() public {
        IPortableAccountCore.Signer[] memory list = _single();
        uint256 deadline = block.timestamp + 1 hours;
        address target = address(implementation);
        address account = factory.getAddressForSigners(list);
        bytes memory signatures =
            _pack(_ecdsa(aliceKey, bootloader.migrationHash(account, bundler, target, "", deadline)));
        vm.prank(address(0xaa));
        framesFactory.createAccountForSigners(list);
        Bootloader boot = Bootloader(payable(account));
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        boot.migrateSigned(bundler, target, "", deadline, signatures);
        vm.prank(bundler);
        boot.migrateSigned(bundler, target, "", deadline, signatures);
        assertEq(boot.implementation(), target);
        assertEq(boot.updateNonce(), 1);
        _assertSigners(boot, list);
    }

    function test_signedIncompatibleMigrationRollsBackCreation() public {
        IPortableAccountCore.Signer[] memory list = _single();
        address account = factory.getAddressForSigners(list);
        address target = address(counter);
        bytes memory data = abi.encodeCall(counter.increment, ());
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 hash = bootloader.migrationHash(account, address(this), target, data, deadline);
        bytes memory signatures = _pack(_ecdsa(aliceKey, hash));
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidImplementation.selector, target));
        issuer.createAndMigrate(list, target, data, deadline, signatures);
        assertEq(account.code.length, 0);
    }
}
