// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {ERC7913P256Verifier} from "@openzeppelin/contracts/utils/cryptography/verifiers/ERC7913P256Verifier.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {IPortableAccountCore as Core, IPortableImplementation, SIGNER_STORAGE} from "../src/IPortableAccountCore.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {PortableAccountCore} from "../src/PortableAccountCore.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

/// Test destination with no native transport requirements.
contract SetupWallet is PortableAccountCore, IPortableImplementation {
    uint256 public setting;

    function checkSigners(Signer[] calldata) external pure returns (bytes32) {
        return SIGNER_STORAGE;
    }

    function setup(uint256 value) external onlySelf {
        require(updateNonce() == 1);
        setting = value;
    }

    function changePolicy() external onlySelf {
        _replaceSigners(new Signer[](0));
    }

    function nestedMigration(address destination) external onlySelf {
        this.migrate(destination, "");
    }

    function _authorizeMigration() internal view override onlySelf {}
}

contract DifferentLayout is IPortableImplementation {
    function checkSigners(Core.Signer[] calldata) external pure returns (bytes32) {
        return keccak256("different.layout");
    }
}

contract GenericBootloaderTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    function _single() private view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
    }

    function test_addressCommitsToBootstrapCodeAndOrderedVerifierKeyPairs() public {
        Core.Signer[] memory initial = _hybridSigners(alice, _key("generic"));
        bytes memory init = abi.encodeCall(bootloader.initializeBootloader, (initial));
        bytes memory creation = abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(bootloader), init));
        bytes32 hash = keccak256(abi.encodePacked(hex"ff", address(issuer), bytes32(0), keccak256(creation)));
        address predicted = issuer.getAddress(initial);
        assertEq(predicted, address(uint160(uint256(hash))));
        assertEq(predicted.code.length, 0);
        (initial[0], initial[1]) = (initial[1], initial[0]);
        assertNotEq(issuer.getAddress(initial), predicted);
        (initial[0], initial[1]) = (initial[1], initial[0]);
        initial[0].key = abi.encodePacked(recipient);
        assertNotEq(issuer.getAddress(initial), predicted);
        initial[0] = _signer(new EcdsaVerifier(), abi.encodePacked(alice));
        assertNotEq(issuer.getAddress(initial), predicted);
    }

    function test_sameRecipeOnAnotherChainWithoutEntryPointOrFrameHelper() public {
        Core.Signer[] memory initial = _hybridSigners(alice, _key("same"));
        uint256 before = vm.snapshotState();
        BootloaderFactory first = new BootloaderFactory{salt: 0}();
        address predicted = first.getAddress(initial);
        address original = address(first.bootloader());
        bytes32 codeHash = original.codehash;
        assertEq(first.create(initial), predicted);
        assertTrue(vm.revertToState(before));

        vm.chainId(block.chainid + 1);
        vm.etch(address(entryPoint), "");
        vm.etch(frameHelper, "");
        BootloaderFactory second = new BootloaderFactory{salt: 0}();
        assertEq(address(first), address(second));
        assertEq(original, address(second.bootloader()));
        assertEq(original.codehash, codeHash);
        assertEq(second.getAddress(initial), predicted);
        assertEq(second.create(initial), predicted);
    }

    function test_onlyIssuerCanInitializeDuringConstruction() public {
        Core.Signer[] memory initial = _single();
        vm.expectRevert(Bootloader.NotCreatingProxy.selector);
        bootloader.initializeBootloader(initial);
        vm.expectRevert(Bootloader.NotCreatingProxy.selector);
        new ERC1967Proxy(address(bootloader), abi.encodeCall(bootloader.initializeBootloader, (initial)));
        vm.prank(recipient);
        Bootloader boot = Bootloader(payable(issuer.create(initial)));
        assertEq(boot.implementation(), address(bootloader));
        assertEq(bootloader.signers().length, 0);
        _assertSigners(boot, initial);
        assertEq(boot.updateNonce(), 0);
        vm.prank(address(issuer));
        vm.expectRevert(Bootloader.NotCreatingProxy.selector);
        boot.initializeBootloader(initial);
        vm.expectRevert(Core.NotSelf.selector);
        boot.migrate(address(implementation), "");
        assertEq(issuer.create(initial), address(boot));
    }

    function test_prefundedHybridDeploymentKeepsBalanceAndReportsStateFootprint() public {
        Core.Signer[] memory initial = _hybridSigners(alice, _key("prefunded"));
        address account = issuer.getAddress(initial);
        vm.deal(account, 1 ether);
        vm.record();
        assertEq(issuer.create(initial), account);
        (, bytes32[] memory writes) = vm.accesses(account);
        uint256 slots;
        for (uint256 i; i < writes.length; ++i) {
            if (vm.load(account, writes[i]) == 0) continue;
            uint256 j;
            while (j < i && writes[j] != writes[i]) ++j;
            if (j == i) ++slots;
        }
        emit log_named_uint("hybrid proxy nonzero slots before installation", slots);
        emit log_named_uint("hybrid proxy runtime bytes", account.code.length);
        assertEq(account.balance, 1 ether);
        _assertSigners(Core(account), initial);
    }

    function test_threeCustomSignersRequireEveryProofInOrder() public {
        vm.etch(address(ecdsaVerifier), "");
        vm.etch(address(leanSphincsVerifier), "");
        EcdsaVerifier custom = new EcdsaVerifier();
        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        (address carter, uint256 carterKey) = makeAddrAndKey("carter");
        Core.Signer[] memory list = new Core.Signer[](3);
        list[0] = _signer(custom, abi.encodePacked(alice));
        list[1] = _signer(custom, abi.encodePacked(bob));
        list[2] = _signer(custom, abi.encodePacked(carter));
        address account = issuer.getAddress(list);
        address target = address(implementation);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = bootloader.migrationHash(account, target, "", deadline);
        bytes memory a = _ecdsa(aliceKey, digest);
        bytes memory b = _ecdsa(bobKey, digest);
        bytes memory c = _ecdsa(carterKey, digest);
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline, _pack(a, b));
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline, _pack(a, c, b));
        assertEq(issuer.createAndMigrate(list, target, "", deadline, _pack(a, b, c)), account);
        _assertSigners(Core(account), list);
    }

    function test_pqOnlyCreationWithoutEcdsa() public {
        vm.etch(address(ecdsaVerifier), "");
        LeanSphincsSigner.Key memory key = _key("pq-only");
        Core.Signer[] memory list = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        address predicted = issuer.getAddress(list);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 hash = bootloader.migrationHash(predicted, address(implementation), "", deadline);
        issuer.createAndMigrate(list, address(implementation), "", deadline, _pack(key.sign(hash, 0)));
        assertEq(Bootloader(payable(predicted)).implementation(), address(implementation));
        _assertSigners(Core(predicted), list);
    }

    function test_genericRegistrationRejectsEmptyInvalidAndDuplicateRecords() public {
        vm.expectRevert(Core.NoSigners.selector);
        issuer.getAddress(new Core.Signer[](0));
        Core.Signer[] memory list = _single();
        list[0].verifier = IVerifier(recipient);
        vm.expectRevert(abi.encodeWithSelector(Core.NotAVerifier.selector, recipient));
        issuer.getAddress(list);
        list[0] = _signer(new EcdsaVerifier(), "");
        vm.expectPartialRevert(Core.InvalidKey.selector);
        issuer.getAddress(list);
        list = new Core.Signer[](2);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        list[1] = list[0];
        vm.expectPartialRevert(Core.DuplicateSigner.selector);
        issuer.getAddress(list);
        vm.expectPartialRevert(Core.DuplicateSigner.selector);
        issuer.create(list);
    }

    function test_plainERC7913WorksWithCompatibleWalletOnly() public {
        vm.etch(address(ecdsaVerifier), "");
        vm.etch(address(leanSphincsVerifier), "");
        (uint256 x, uint256 y) = vm.publicKeyP256(aliceKey);
        Core.Signer[] memory list = new Core.Signer[](1);
        list[0] = _signer(IVerifier(address(new ERC7913P256Verifier())), abi.encode(x, y));
        address predicted = issuer.getAddress(list);
        uint256 deadline = block.timestamp + 1 days;
        bytes32 digest = bootloader.migrationHash(predicted, address(implementation), "", deadline);
        (bytes32 r, bytes32 s) = vm.signP256(aliceKey, digest);
        if (uint256(s) > P256.N / 2) s = bytes32(P256.N - uint256(s));
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, address(implementation), "", deadline, _pack(abi.encode(r, bytes32(0))));
        // The proof succeeds. Only the destination's native-claim check rejects this key.
        vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, address(implementation)));
        issuer.createAndMigrate(list, address(implementation), "", deadline, _pack(abi.encode(r, s)));
        assertEq(predicted.code.length, 0);

        address target = address(new SetupWallet());
        digest = bootloader.migrationHash(predicted, target, "", deadline);
        (r, s) = vm.signP256(aliceKey, digest);
        if (uint256(s) > P256.N / 2) s = bytes32(P256.N - uint256(s));
        assertEq(issuer.createAndMigrate(list, target, "", deadline, _pack(abi.encode(r, s))), predicted);
        assertEq(Bootloader(payable(predicted)).implementation(), target);
        _assertSigners(Core(predicted), list);
    }

    function test_relayHashMatchesWalletTypedData() public view {
        address proxy = issuer.getAddress(_single());
        bytes memory data = hex"01020304";
        string memory typedData = string.concat(
            '{"primaryType":"Migrate","types":{"EIP712Domain":[',
            '{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Migrate":[{"name":"bootloader","type":"address"},',
            '{"name":"implementation","type":"address"},{"name":"initData","type":"bytes"},{"name":"deadline","type":"uint256"}]},',
            '"domain":{"name":"Bootloader","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(proxy),
            '"},"message":{"bootloader":"',
            vm.toString(address(bootloader)),
            '","implementation":"',
            vm.toString(address(implementation)),
            '","initData":"',
            vm.toString(data),
            '","deadline":123456789}}'
        );
        assertEq(
            bootloader.migrationHash(proxy, address(implementation), data, 123456789), vm.eip712HashTypedData(typedData)
        );
    }

    function test_directHybridBootWithoutEntryPointOrFrames() public {
        vm.etch(address(entryPoint), "");
        LeanSphincsSigner.Key memory key = _key("relayed");
        Core.Signer[] memory list = _hybridSigners(alice, key);
        address account = issuer.getAddress(list);
        uint256 deadline = block.timestamp + 1 days;
        address target = address(implementation);
        bytes32 hash = bootloader.migrationHash(account, target, "", deadline);
        bytes memory signatures = _hybrid(aliceKey, key, hash);

        vm.startPrank(bundler);
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline, _pack(_ecdsa(aliceKey, hash)));
        vm.expectRevert(Bootloader.InvalidAuthorization.selector);
        issuer.createAndMigrate(list, target, "", deadline, _flipped(signatures, signatures.length - 1, 0));
        assertEq(account.code.length, 0);
        assertEq(issuer.createAndMigrate(list, target, "", deadline, signatures), account);
        assertEq(Bootloader(payable(account)).implementation(), address(implementation));
        _assertSigners(Core(account), list);
        assertEq(Core(account).updateNonce(), 1);
        vm.expectRevert(Core.AlreadyInitialized.selector);
        issuer.createAndMigrate(list, target, "", deadline, signatures);
        vm.stopPrank();
    }

    function test_authorizationBindsDomainListDeadlineDestinationAndSetup() public {
        Core.Signer[] memory list = _single();
        address account = issuer.getAddress(list);
        uint256 deadline = block.timestamp + 1 days;
        address target = address(implementation);
        bytes32 hash = bootloader.migrationHash(account, target, "", deadline);
        bytes memory signatures = _pack(_ecdsa(aliceKey, hash));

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
        Core.Signer[] memory list = _single();
        uint256 deadline = block.timestamp + 1 hours;
        address target = address(implementation);
        address account = issuer.getAddress(list);
        bytes memory signatures = _pack(_ecdsa(aliceKey, bootloader.migrationHash(account, target, "", deadline)));
        vm.prank(recipient);
        issuer.create(list);
        Bootloader boot = Bootloader(payable(account));
        vm.expectRevert(Core.AlreadyInitialized.selector);
        issuer.createAndMigrate(list, target, "", deadline, signatures);
        vm.prank(bundler);
        boot.migrateSigned(target, "", deadline, signatures);
        assertEq(boot.implementation(), target);
        assertEq(boot.updateNonce(), 1);
        _assertSigners(boot, list);
    }

    function test_incompatibleDestinationsRollBackCreation() public {
        Core.Signer[] memory list = _single();
        address account = issuer.getAddress(list);
        address[3] memory targets = [address(counter), address(_create(list)), address(new DifferentLayout())];
        uint256 deadline = block.timestamp + 1 hours;
        for (uint256 i; i < targets.length; ++i) {
            address target = targets[i];
            bytes32 hash = bootloader.migrationHash(account, target, "", deadline);
            bytes memory proofs = _pack(_ecdsa(aliceKey, hash));
            vm.expectRevert(abi.encodeWithSelector(Core.InvalidImplementation.selector, target));
            issuer.createAndMigrate(list, target, "", deadline, proofs);
            assertEq(account.code.length, 0);
        }
    }

    function test_signedSetupCannotRotateOrNestAMigrationAndCanRetry() public {
        Core.Signer[] memory list = _single();
        address account = issuer.create(list);
        SetupWallet wallet = new SetupWallet();
        address target = address(wallet);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory setup = abi.encodeCall(wallet.changePolicy, ());
        bytes32 hash = bootloader.migrationHash(account, target, setup, deadline);
        Bootloader boot = Bootloader(payable(account));
        bytes memory proofs = _pack(_ecdsa(aliceKey, hash));
        vm.expectRevert(Core.SignersChanged.selector);
        boot.migrateSigned(target, setup, deadline, proofs);
        setup = abi.encodeCall(wallet.nestedMigration, (address(implementation)));
        hash = bootloader.migrationHash(account, target, setup, deadline);
        proofs = _pack(_ecdsa(aliceKey, hash));
        vm.expectRevert(Core.AlreadyInitialized.selector);
        boot.migrateSigned(target, setup, deadline, proofs);
        assertEq(boot.implementation(), address(bootloader));
        assertEq(boot.updateNonce(), 0);
        _assertSigners(boot, list);

        setup = abi.encodeCall(wallet.setup, (42));
        hash = bootloader.migrationHash(account, target, setup, deadline);
        proofs = _pack(_ecdsa(aliceKey, hash));
        vm.prank(recipient);
        boot.migrateSigned(target, setup, deadline, proofs);
        assertEq(boot.implementation(), target);
        assertEq(boot.updateNonce(), 1);
        assertEq(SetupWallet(payable(account)).setting(), 42);
        _assertSigners(boot, list);
    }
}
