// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TestPaymasterAcceptAll} from "account-abstraction/test/TestPaymasterAcceptAll.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {Factory4337} from "../src/factories/Factory4337.sol";
import {FactoryFrames} from "../src/factories/FactoryFrames.sol";
import {Boot4337} from "../src/boot/Boot4337.sol";
import {IPortableAccountCore, IPortableImplementation, SIGNER_STORAGE} from "../src/IPortableAccountCore.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {FrameValidation} from "../src/frame/FrameValidation.sol";
import {CanonicalVerifiers} from "../src/verifiers/CanonicalVerifiers.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

/// A destination with wallet-specific setup and the standard list.
contract Wallet is LeanAccount {
    uint256 public setting;
    address immutable ENTRY_POINT;

    constructor(address helper, address entryPoint) LeanAccount(new Signer[](0), helper) {
        ENTRY_POINT = entryPoint;
    }

    function setup(uint256 value) external {
        require(msg.sender == ENTRY_POINT && address(this) != IMPLEMENTATION && setting == 0);
        setting = value;
    }

    // Deliberately incompatible setup. The migration must roll this write back.
    function changePolicy() external {
        require(msg.sender == ENTRY_POINT);
        _replaceSigners(new Signer[](0));
    }
}

contract DifferentLayout is IPortableImplementation {
    function checkSigners(IPortableAccountCore.Signer[] calldata) external pure returns (bytes32) {
        return keccak256("different.layout");
    }
}

contract AccountBootloaderTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;
    bytes18 constant SEED = bytes18(keccak256("seed"));
    bytes18 constant ROOT = bytes18(keccak256("root"));

    function _bootOp(bytes memory application, LeanSphincsSigner.Key memory key)
        private
        view
        returns (PackedUserOperation memory op)
    {
        address sender = factory.getAddress(alice, key.pkSeed, key.pkRoot);
        bytes memory init = sender.code.length == 0 ? _initCode(alice, key.pkSeed, key.pkRoot) : bytes("");
        op = _op(sender, init, application);
        op.accountGasLimits = bytes32((uint256(499_999) << 128) | 250_000);
        op.preVerificationGas = 450_000;
    }

    function _boot(address target, bytes memory setup, LeanSphincsSigner.Key memory key)
        private
        view
        returns (PackedUserOperation memory)
    {
        return _bootOp(abi.encodeCall(IPortableAccountCore.migrate, (target, setup)), key);
    }

    function _signInstall(PackedUserOperation memory op, address target, LeanSphincsSigner.Key memory key)
        private
        view
    {
        bytes memory update = abi.encodePacked(target);
        bytes32 digest = bootloader.validationUpdateHash(
            op.sender, 0, _hybridSigners(alice, key), entryPoint.getUserOpHash(op), update
        );
        op.signature = _updateSignature(update, _hybrid(aliceKey, key, digest));
    }

    function test_addressCommitsOnlyToInitialKeysForThisRecipe() public view {
        bytes memory init = abi.encodeCall(bootloader.initializeBootloader, (factory.hybridSigners(alice, SEED, ROOT)));
        bytes memory creation = abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(bootloader), init));
        bytes32 hash = keccak256(abi.encodePacked(hex"ff", address(issuer), bytes32(0), keccak256(creation)));
        address predicted = factory.getAddress(alice, SEED, ROOT);
        assertEq(predicted, address(uint160(uint256(hash))));
        assertNotEq(predicted, factory.getAddress(recipient, SEED, ROOT));
        assertNotEq(predicted, factory.getAddress(alice, ROOT, ROOT));
        assertNotEq(predicted, factory.getAddress(alice, SEED, SEED));
        assertEq(predicted.code.length, 0);
    }

    function test_sameRecipeOnAnotherChainWithoutEntryPoint() public {
        uint256 before = vm.snapshotState();
        BootloaderFactory first = new BootloaderFactory{salt: 0}();
        Factory4337 erc = new Factory4337(first);
        Bootloader initial = first.bootloader();
        address predicted = erc.getAddress(alice, SEED, ROOT);
        address helper = initial.frameHelper();
        bytes32 codeHash = address(initial).codehash;
        vm.prank(address(entryPoint.senderCreator()));
        assertEq(erc.createAccount(alice, SEED, ROOT), predicted);
        assertTrue(vm.revertToState(before));

        vm.chainId(block.chainid + 1);
        vm.etch(address(entryPoint), "");
        BootloaderFactory second = new BootloaderFactory{salt: 0}();
        FactoryFrames nativeFactory = new FactoryFrames(second);
        assertEq(address(first), address(second));
        assertEq(address(initial), address(second.bootloader()));
        assertEq(address(initial).codehash, codeHash);
        assertEq(initial.frameHelper(), helper);
        assertEq(nativeFactory.getAddress(alice, SEED, ROOT), predicted);
        vm.prank(address(0xaa));
        assertEq(nativeFactory.createAccount(alice, SEED, ROOT), predicted);
    }

    function test_changingAdaptersLeavesTheAddressAndAuthorityAlone() public {
        Factory4337 another = new Factory4337(issuer);
        address predicted = another.getAddress(alice, SEED, ROOT);
        assertNotEq(address(another), address(factory));
        assertEq(predicted, framesFactory.getAddress(alice, SEED, ROOT));
        assertEq(predicted, factory.getAddress(alice, SEED, ROOT));
        IPortableAccountCore.Signer[] memory initial = factory.hybridSigners(alice, SEED, ROOT);
        assertEq(issuer.getAddress(initial), predicted);
        vm.prank(recipient);
        assertEq(issuer.create(initial), predicted);
        Bootloader boot = Bootloader(payable(predicted));
        assertEq(boot.implementation(), address(bootloader));
        _assertSigners(boot, initial);
        assertEq(boot.updateNonce(), 0);
        vm.prank(recipient);
        vm.expectRevert(IPortableAccountCore.NotSelf.selector);
        boot.migrate(address(implementation), "");
    }

    function test_canonicalProfileRequiresExactVerifierCode() public {
        address[3] memory dependencies = [address(ecdsaVerifier), address(leanSphincsVerifier), address(leanSphincs)];
        for (uint256 i; i < dependencies.length; ++i) {
            address dependency = dependencies[i];
            bytes memory expected = dependency.code;
            bytes memory err = abi.encodeWithSelector(CanonicalVerifiers.UnexpectedVerifierCode.selector, dependency);
            vm.etch(dependency, "");
            vm.expectRevert(err);
            factory.getAddress(alice, SEED, ROOT);
            vm.etch(dependency, hex"00");
            vm.expectRevert(err);
            factory.getAddress(alice, SEED, ROOT);
            vm.etch(dependency, expected);
        }
    }

    function test_deploymentRechecksExistingVerifierCode() public {
        Deploy script = new Deploy();
        script.deployVerifiers();
        vm.etch(address(leanSphincs), hex"00");
        vm.expectRevert(
            abi.encodeWithSelector(CanonicalVerifiers.UnexpectedVerifierCode.selector, address(leanSphincs))
        );
        script.deployVerifiers();
    }

    function test_constructionGuardsAndCanonicalSigners() public {
        vm.expectRevert(Factory4337.NotSenderCreator.selector);
        factory.createAccount(alice, SEED, ROOT);
        vm.expectRevert(FrameValidation.NotFrameEntryPoint.selector);
        framesFactory.createAccount(alice, SEED, ROOT);
        IPortableAccountCore.Signer[] memory initial = factory.hybridSigners(alice, SEED, ROOT);
        vm.expectRevert(Bootloader.NotCreatingProxy.selector);
        bootloader.initializeBootloader(initial);

        address creator = address(entryPoint.senderCreator());
        vm.prank(creator);
        Bootloader boot = Bootloader(payable(factory.createAccount(alice, SEED, ROOT)));
        assertEq(boot.implementation(), address(bootloader));
        assertEq(bootloader.signers().length, 0);
        _assertSigners(boot, factory.hybridSigners(alice, SEED, ROOT));
        vm.prank(address(issuer));
        vm.expectRevert(Bootloader.NotCreatingProxy.selector);
        boot.initializeBootloader(initial);
        vm.expectRevert(IPortableAccountCore.NotSelf.selector);
        boot.migrate(address(implementation), "");
        vm.prank(creator);
        assertEq(factory.createAccount(alice, SEED, ROOT), address(boot));
    }

    function test_invalidInitialKeysHaveNoPredictedOrDeployableAccount() public {
        address creator = address(entryPoint.senderCreator());
        vm.expectRevert();
        factory.getAddress(address(0), SEED, ROOT);
        vm.expectRevert();
        factory.getAddress(alice, SEED, 0);
        vm.prank(creator);
        vm.expectRevert();
        factory.createAccount(address(0), SEED, ROOT);
        vm.prank(creator);
        vm.expectRevert();
        factory.createAccount(alice, SEED, 0);
    }

    function test_firstUserOperationInstallsDualAccountThenPays() public {
        LeanSphincsSigner.Key memory key = _key("boot");
        PackedUserOperation memory op = _bootOp("", key);
        vm.deal(op.sender, 10 ether);
        _signInstall(op, address(implementation), key);
        assertEq(abi.encode(op).length, 6336);
        vm.expectEmit(address(issuer));
        emit BootloaderFactory.AccountCreated(op.sender);
        vm.expectEmit(op.sender);
        emit IPortableAccountCore.Migrated(address(implementation));
        _handle(op);
        _logGas("deploy and migrate", op);

        LeanAccountWith4337 account = LeanAccountWith4337(payable(op.sender));
        assertEq(account.implementation(), address(implementation));
        assertEq(entryPoint.getNonce(op.sender, 0), 1);
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, _hybridSigners(alice, key));
        assertEq(uint256(vm.load(op.sender, SIGNER_STORAGE)), 2);
        // The dynamic array and all its elements retain their original storage addresses.
        assertEq(uint256(vm.load(op.sender, bytes32(uint256(SIGNER_STORAGE) + 1))), 1);
        vm.prank(address(entryPoint.senderCreator()));
        assertEq(factory.createAccount(alice, key.pkSeed, key.pkRoot), op.sender);
        assertEq(account.implementation(), address(implementation));
        op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_singleHybridAuthorizationInstallsAndPaysInFirstOperation() public {
        LeanSphincsSigner.Key memory key = _key("first payment");
        bytes memory payment = abi.encodeCall(BaseAccount.execute, (recipient, 1 ether, ""));
        PackedUserOperation memory op = _bootOp(payment, key);
        vm.deal(op.sender, 10 ether);
        _signInstall(op, address(implementation), key);
        assertEq(op.signature.length, 8 + 20 + 2 + ECDSA_SIGNATURE + 2 + LEAN_SPHINCS_SIGNATURE);
        assertEq(abi.encode(op).length, 6496);
        op.callData = abi.encodeCall(BaseAccount.execute, (recipient, 2 ether, ""));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.callData = payment;
        bytes memory signed = op.signature;
        op.signature = _flipped(signed, 8, 0);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(op.sender.code.length, 0);
        op.signature = signed;
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(LeanAccountWith4337(payable(op.sender)).implementation(), address(implementation));
        _assertSigners(IPortableAccountCore(op.sender), _hybridSigners(alice, key));
    }

    function test_failedFirstPaymentKeepsWalletAndRetriesPaymentOnly() public {
        LeanSphincsSigner.Key memory key = _key("failed payment");
        bytes memory payment = abi.encodeCall(BaseAccount.execute, (recipient, 20 ether, ""));
        PackedUserOperation memory op = _bootOp(payment, key);
        vm.deal(op.sender, 10 ether);
        op.accountGasLimits = bytes32((uint256(495_000) << 128) | 250_000);
        _signInstall(op, address(implementation), key);
        _handleFailedExecution(op);
        assertEq(recipient.balance, 0);
        LeanAccountWith4337 account = LeanAccountWith4337(payable(op.sender));
        assertEq(account.implementation(), address(implementation));
        assertEq(account.updateNonce(), 1);
        _assertSigners(account, _hybridSigners(alice, key));

        vm.deal(op.sender, 30 ether);
        op = _pay(account, 20 ether);
        assertEq(op.nonce, 1);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 20 ether);
        assertEq(account.updateNonce(), 1);
    }

    function test_framesOnlyDestinationRequiresEmptyApplicationAndWorksWithPaymaster() public {
        LeanSphincsSigner.Key memory key = _key("sponsor");
        LeanAccount frames = new LeanAccount(new IPortableAccountCore.Signer[](0), frameHelper);
        TestPaymasterAcceptAll sponsor = new TestPaymasterAcceptAll(entryPoint);
        sponsor.deposit{value: 1 ether}();
        PackedUserOperation memory op = _bootOp(abi.encodeCall(BaseAccount.execute, (recipient, 0, "")), key);
        op.paymasterAndData = abi.encodePacked(address(sponsor), uint128(100_000), uint128(0));
        _signInstall(op, address(frames), key);
        vm.expectPartialRevert(IEntryPoint.FailedOpWithRevert.selector);
        _handle(op);
        assertEq(op.sender.code.length, 0);
        op.callData = "";
        _signInstall(op, address(frames), key);
        _handle(op);
        assertEq(LeanAccount(payable(op.sender)).implementation(), address(frames));
        assertEq(op.sender.balance, 0);
        assertLt(sponsor.getDeposit(), 1 ether);
    }

    function test_sponsoredFirstOperationCanInstallFramesOnlyWithSetup() public {
        LeanSphincsSigner.Key memory key = _key("sponsored");
        Wallet wallet = new Wallet(frameHelper, address(entryPoint));
        TestPaymasterAcceptAll sponsor = new TestPaymasterAcceptAll(entryPoint);
        sponsor.deposit{value: 1 ether}();
        PackedUserOperation memory op = _boot(address(wallet), abi.encodeCall(wallet.setup, (42)), key);
        op.paymasterAndData = abi.encodePacked(address(sponsor), uint128(100_000), uint128(0));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        assertLe(abi.encode(op).length, 8192);
        _handle(op);

        Wallet account = Wallet(payable(op.sender));
        assertEq(account.implementation(), address(wallet));
        assertEq(account.setting(), 42);
        assertEq(op.sender.balance, 0);
        assertLt(sponsor.getDeposit(), 1 ether);
        _assertSigners(account, _hybridSigners(alice, key));
    }

    function test_atomicSetupBindsBothKeysDestinationAndSetup() public {
        LeanSphincsSigner.Key memory key = _key("bound");
        PackedUserOperation memory op = _boot(address(implementation), "", key);
        vm.deal(op.sender, 10 ether);
        bytes32 digest = entryPoint.getUserOpHash(op);
        bytes memory ecdsa = _ecdsa(aliceKey, digest);
        bytes memory pq = key.sign(digest, 0);
        op.signature = _pack(ecdsa);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _pack(pq);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _pack(ecdsa, pq);
        op.callData = abi.encodeCall(IPortableAccountCore.migrate, (address(implementation), hex"01"));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.callData = abi.encodeCall(IPortableAccountCore.migrate, (recipient, ""));
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(op.sender.code.length, 0);
    }

    function test_bootDoesNotValidateAnOrdinaryCall() public {
        vm.prank(address(entryPoint.senderCreator()));
        Bootloader boot = Bootloader(payable(factory.createAccount(alice, SEED, ROOT)));
        PackedUserOperation memory op = _op(address(boot), "", abi.encodeCall(BaseAccount.execute, (recipient, 1, "")));
        vm.expectRevert(Boot4337.NotEntryPoint.selector);
        boot.validateUserOp(op, bytes32(0), 0);
        vm.prank(address(entryPoint));
        vm.expectRevert(Boot4337.MigrationRequired.selector);
        boot.validateUserOp(op, bytes32(0), 0);
    }

    function test_migrationRefusesAnotherProxyAndAnIncompatibleLayout() public {
        vm.prank(address(entryPoint.senderCreator()));
        Bootloader boot = Bootloader(payable(factory.createAccount(alice, SEED, ROOT)));
        address proxy = address(_create(boot.signers()));
        address wrongLayout = address(new DifferentLayout());

        vm.startPrank(address(entryPoint));
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidImplementation.selector, proxy));
        boot.migrate(proxy, "");
        vm.expectRevert(abi.encodeWithSelector(IPortableAccountCore.InvalidImplementation.selector, wrongLayout));
        boot.migrate(wrongLayout, "");
        vm.stopPrank();
        assertEq(boot.implementation(), address(bootloader));
        _assertSigners(boot, factory.hybridSigners(alice, SEED, ROOT));
    }

    function test_failedSetupLeavesBootAccountForRetryWithoutInitCode() public {
        LeanSphincsSigner.Key memory key = _key("retry");
        Wallet wallet = new Wallet(frameHelper, address(entryPoint));
        PackedUserOperation memory op = _boot(address(wallet), abi.encodeCall(wallet.changePolicy, ()), key);
        vm.deal(op.sender, 10 ether);
        bytes32 digest = entryPoint.getUserOpHash(op);
        op.signature = _hybrid(aliceKey, key, digest);
        vm.expectEmit(address(entryPoint));
        emit IEntryPoint.UserOperationRevertReason(
            digest, op.sender, 0, abi.encodeWithSelector(IPortableAccountCore.SignersChanged.selector)
        );
        _handle(op);
        Bootloader boot = Bootloader(payable(op.sender));
        assertEq(boot.implementation(), address(bootloader));
        _assertSigners(boot, _hybridSigners(alice, key));

        op = _boot(address(implementation), "", key);
        assertEq(op.initCode.length, 0);
        assertEq(op.nonce, 1);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(boot.implementation(), address(implementation));
        _assertSigners(boot, _hybridSigners(alice, key));
    }
}
