// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC1967} from "@openzeppelin/contracts/interfaces/IERC1967.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";

import {IVerifier} from "../src/IVerifier.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanFrameOnlyAccount} from "../src/frame/LeanFrameOnlyAccount.sol";
import {IFrameVerifier} from "../src/frame/IFrameVerifier.sol";
import {LeanAccountFactory} from "../src/LeanAccountFactory.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Counter, Setup} from "./utils/Setup.sol";

contract RevertingVerifier is IVerifier, IFrameVerifier {
    function isKey(bytes calldata) external pure returns (bool) {
        return true;
    }

    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bool) {
        revert("the second verifier was called");
    }

    function frameClaim(bytes calldata) external pure returns (address, bytes32) {
        return (address(0x81a3), bytes32(uint256(1)));
    }
}

/// LeanAccount and its factory under the EntryPoint v0.9. The user operations are signed in the test: ECDSA by
/// the cheatcode, leanSphincs by test/utils/LeanSphincsSigner.sol.
contract LeanAccountTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    /// ERC-1967: where a proxy keeps the address of its implementation.
    bytes32 constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    // ------------------------------------------------------------------ the factory

    function test_factory_makesTheAccountOfTheDefaultSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = factory.hybridSigners(alice, key.pkSeed, key.pkRoot);
        assertEq(signers.length, 2);
        assertEq(address(signers[0].verifier), address(ecdsaVerifier));
        assertEq(signers[0].key, abi.encodePacked(alice));
        assertEq(address(signers[1].verifier), address(leanSphincsVerifier));
        assertEq(signers[1].key, abi.encodePacked(key.pkSeed, key.pkRoot));
        assertEq(signers[1].key.length, 36);

        address predicted = factory.getAddress(signers);
        assertEq(predicted.code.length, 0);

        vm.expectEmit(predicted);
        emit LeanFrameOnlyAccount.SignerAdded(ecdsaVerifier, signers[0].key);
        vm.expectEmit(predicted);
        emit LeanFrameOnlyAccount.SignerAdded(leanSphincsVerifier, signers[1].key);
        vm.expectEmit(address(factory));
        emit LeanAccountFactory.AccountCreated(predicted);
        LeanAccount account = factory.createAccount(signers);

        assertEq(address(account), predicted);
        assertEq(address(account.entryPoint()), address(entryPoint));
        _assertSigners(account, signers);
        // the account is a proxy (ERC-1967) to the implementation
        assertEq(address(uint160(uint256(vm.load(address(account), IMPLEMENTATION_SLOT)))), address(implementation));
        assertEq(address(factory.implementation()), address(implementation));
        assertEq(address(factory.ecdsaVerifier()), address(ecdsaVerifier));
        assertEq(address(factory.leanSphincsVerifier()), address(leanSphincsVerifier));
    }

    function test_factory_leanSphincsSignersIsTheKeyAlone() public view {
        LeanFrameOnlyAccount.Signer[] memory signers =
            factory.leanSphincsSigners(bytes18(keccak256("seed")), bytes18(keccak256("root")));
        assertEq(signers.length, 1);
        assertEq(address(signers[0].verifier), address(leanSphincsVerifier));
        assertEq(signers[0].key, abi.encodePacked(bytes18(keccak256("seed")), bytes18(keccak256("root"))));
    }

    function test_factory_createAccountTwiceReturnsTheSameAccount() public {
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, _key("alice"));
        LeanAccount first = factory.createAccount(signers);
        vm.recordLogs();
        LeanAccount second = factory.createAccount(signers);
        assertEq(address(first), address(second));
        assertEq(vm.getRecordedLogs().length, 0, "nothing is made or added the second time");
        _assertSigners(second, signers);
    }

    /// The address is of the list: other keys, another order, a signer less, each is another account.
    function test_factory_oneAccountPerListOfSigners() public {
        bytes18 seed = bytes18(keccak256("seed"));
        bytes18 root = bytes18(keccak256("root"));
        address account = factory.getAddress(factory.hybridSigners(alice, seed, root));
        assertNotEq(account, factory.getAddress(factory.hybridSigners(makeAddr("bob"), seed, root)));
        assertNotEq(account, factory.getAddress(factory.hybridSigners(alice, seed, bytes18(uint144(root) ^ 1))));
        assertNotEq(account, factory.getAddress(factory.hybridSigners(alice, bytes18(uint144(seed) ^ 1), root)));
        assertNotEq(account, factory.getAddress(factory.leanSphincsSigners(seed, root)));

        LeanFrameOnlyAccount.Signer[] memory swapped = factory.hybridSigners(alice, seed, root);
        (swapped[0], swapped[1]) = (swapped[1], swapped[0]);
        assertNotEq(account, factory.getAddress(swapped));
        assertEq(address(factory.createAccount(swapped)), factory.getAddress(swapped));
    }

    function _refused(LeanFrameOnlyAccount.Signer[] memory signers, bytes memory err) internal {
        vm.expectRevert(err);
        factory.getAddress(signers);
        vm.expectRevert(err);
        factory.createAccount(signers);
    }

    /// No account, and no address, for a list an account cannot have: funds sent there could not be moved.
    function test_factory_refusesAListNoAccountCanHave() public {
        bytes memory good = abi.encodePacked(bytes18(keccak256("seed")), bytes18(keccak256("root")));
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](0);
        _refused(signers, abi.encodeWithSelector(LeanFrameOnlyAccount.NoSigners.selector));

        signers = new LeanFrameOnlyAccount.Signer[](2);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));

        // a verifier without code
        IVerifier nothing = IVerifier(makeAddr("no verifier"));
        signers[1] = _signer(nothing, good);
        _refused(signers, abi.encodeWithSelector(LeanFrameOnlyAccount.NotAVerifier.selector, nothing));

        // a leanSphincs key of 35 bytes, of 37, with a zero root, empty
        bytes[4] memory bad = [
            abi.encodePacked(bytes18(keccak256("seed")), bytes17(keccak256("root"))),
            abi.encodePacked(good, hex"00"),
            abi.encodePacked(bytes18(keccak256("seed")), bytes18(0)),
            bytes("")
        ];
        for (uint256 i = 0; i < bad.length; i++) {
            signers[1] = _signer(leanSphincsVerifier, bad[i]);
            _refused(
                signers, abi.encodeWithSelector(LeanFrameOnlyAccount.InvalidKey.selector, leanSphincsVerifier, bad[i])
            );
        }

        // an ECDSA key that is the zero address, an address in a word, 19 bytes
        signers[1] = _signer(leanSphincsVerifier, good);
        bytes[3] memory badOwner =
            [abi.encodePacked(address(0)), abi.encode(alice), abi.encodePacked(bytes19(bytes20(alice)))];
        for (uint256 i = 0; i < badOwner.length; i++) {
            signers[0] = _signer(ecdsaVerifier, badOwner[i]);
            _refused(
                signers, abi.encodeWithSelector(LeanFrameOnlyAccount.InvalidKey.selector, ecdsaVerifier, badOwner[i])
            );
        }

        // a key under the other scheme's verifier
        signers[0] = _signer(ecdsaVerifier, good);
        _refused(signers, abi.encodeWithSelector(LeanFrameOnlyAccount.InvalidKey.selector, ecdsaVerifier, good));

        // the same signer twice
        signers[0] = _signer(leanSphincsVerifier, good);
        _refused(
            signers, abi.encodeWithSelector(LeanFrameOnlyAccount.DuplicateSigner.selector, leanSphincsVerifier, good)
        );

        // Two verifier contracts mapping to the same Frame claim do not create two authorities.
        signers[0] = _signer(new_LeanSphincsVerifier(), good);
        _refused(
            signers,
            abi.encodeWithSelector(
                LeanFrameOnlyAccount.DuplicateFrameClaim.selector, address(leanSphincsProof), keccak256(good)
            )
        );
    }

    function new_LeanSphincsVerifier() internal returns (IVerifier) {
        return
            IVerifier(
                deployCode("LeanSphincsVerifier.sol:LeanSphincsVerifier", abi.encode(leanSphincs, leanSphincsProof))
            );
    }

    function test_factory_refusesAnAddressWithoutCode() public {
        address nothing = makeAddr("nothing");
        vm.expectRevert(abi.encodeWithSelector(LeanAccountFactory.NoCode.selector, nothing));
        new LeanAccountFactory(LeanAccount(payable(nothing)), ecdsaVerifier, leanSphincsVerifier);
        vm.expectRevert(abi.encodeWithSelector(LeanAccountFactory.NoCode.selector, nothing));
        new LeanAccountFactory(implementation, IVerifier(nothing), leanSphincsVerifier);
        vm.expectRevert(abi.encodeWithSelector(LeanAccountFactory.NoCode.selector, nothing));
        new LeanAccountFactory(implementation, ecdsaVerifier, IVerifier(nothing));
    }

    /// An account gets its signers once, from the factory; the implementation gets none.
    function test_initialize_onlyOnceAndNotTheImplementation() public {
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, _key("alice"));
        LeanFrameOnlyAccount.Signer[] memory mallory =
            factory.leanSphincsSigners(bytes18(keccak256("m")), bytes18(keccak256("m")));
        LeanAccount account = factory.createAccount(signers);

        vm.expectRevert(LeanFrameOnlyAccount.AlreadyInitialized.selector);
        account.initialize4337(mallory);
        vm.prank(address(factory));
        vm.expectRevert(LeanFrameOnlyAccount.AlreadyInitialized.selector);
        account.initialize4337(mallory);
        _assertSigners(account, signers);

        vm.expectRevert(LeanFrameOnlyAccount.AlreadyInitialized.selector);
        implementation.initialize4337(mallory);
        assertEq(implementation.signers().length, 0);

        // a proxy takes its signers as it is made: one made without them never has any
        LeanAccount bare = LeanAccount(payable(address(new ERC1967Proxy(address(implementation), ""))));
        vm.expectRevert(LeanAccount.NotInitializer.selector);
        bare.initialize4337(mallory);
        vm.prank(address(factory));
        vm.expectRevert(LeanAccount.NotInitializer.selector);
        bare.initialize4337(mallory);
    }

    // ------------------------------------------------------------------ the default account, through the EntryPoint

    /// The first user operation of a default account deploys it (initCode) and makes a payment.
    function test_handleOps_deploysTheAccountAndExecutes() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, key);
        address sender = factory.getAddress(signers);
        vm.deal(sender, 10 ether);

        PackedUserOperation memory op =
            _op(sender, _initCode(signers), abi.encodeCall(BaseAccount.execute, (recipient, 1 ether, "")));
        bytes32 userOpHash = entryPoint.getUserOpHash(op);
        op.signature = _hybrid(aliceKey, key, userOpHash);
        assertEq(op.signature.length, 2 + ECDSA_SIGNATURE + 2 + LEAN_SPHINCS_SIGNATURE);

        vm.expectEmit(true, true, true, false, address(entryPoint));
        emit IEntryPoint.UserOperationEvent(userOpHash, sender, address(0), 0, true, 0, 0);
        _handle(op);
        _logGas("handleOps, a default account deployed and one payment", op);

        _assertSigners(LeanAccount(payable(sender)), signers);
        assertEq(recipient.balance, 1 ether);
        assertEq(entryPoint.getNonce(sender, 0), 1);
        assertGt(beneficiary.balance, 0, "the bundler is paid");
        assertEq(sender.balance + recipient.balance + beneficiary.balance + entryPoint.balanceOf(sender), 10 ether);
    }

    function test_handleOps_executeAndExecuteBatch() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);

        PackedUserOperation memory op = _op(
            address(account),
            "",
            abi.encodeCall(BaseAccount.execute, (address(counter), 0, abi.encodeCall(Counter.increment, ())))
        );
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        _logGas("handleOps, one call from a default account", op);
        assertEq(counter.count(), 1);

        BaseAccount.Call[] memory calls = new BaseAccount.Call[](3);
        calls[0] = BaseAccount.Call(address(counter), 0, abi.encodeCall(Counter.increment, ()));
        calls[1] = BaseAccount.Call(address(counter), 1 wei, abi.encodeCall(Counter.increment, ()));
        calls[2] = BaseAccount.Call(recipient, 2 ether, "");
        op = _op(address(account), "", abi.encodeCall(BaseAccount.executeBatch, (calls)));
        assertEq(op.nonce, 1);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(counter.count(), 3);
        assertEq(address(counter).balance, 1 wei);
        assertEq(recipient.balance, 2 ether);
        assertEq(entryPoint.getNonce(address(account), 0), 2);
    }

    /// A default account needs both signatures, each of its own key, in the order of the signers.
    function test_handleOps_needsBothSignatures() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        (, uint256 malloryKey) = makeAddrAndKey("mallory");
        PackedUserOperation memory op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory ecdsa = _ecdsa(aliceKey, hash);
        bytes memory pq = key.sign(hash, 0);

        bytes[8] memory refused = [
            _pack(pq), // no ECDSA signature
            _pack(ecdsa), // no leanSphincs signature
            _pack(ecdsa, ""), // an empty leanSphincs signature
            _pack("", pq), // an empty ECDSA signature
            _pack(pq, ecdsa), // the other order
            _pack(_ecdsa(malloryKey, hash), pq), // ECDSA of another key
            _pack(ecdsa, _key("mallory").sign(hash, 0)), // leanSphincs of another key
            _pack(ecdsa, pq, ecdsa) // a signature too many
        ];
        for (uint256 i = 0; i < refused.length; i++) {
            op.signature = refused[i];
            _expectFailedOp("AA24 signature error");
            _handle(op);
        }
        assertEq(recipient.balance, 0);

        op.signature = _pack(ecdsa, pq);
        _handle(op);
        _logGas("handleOps, one payment from a default account", op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_validateUserOp_stopsAfterBadFirstSignature() public {
        LeanFrameOnlyAccount.Signer[] memory list = new LeanFrameOnlyAccount.Signer[](2);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        list[1] = _signer(new RevertingVerifier(), hex"01");
        LeanAccount account = _create(list);

        PackedUserOperation memory op = _op(address(account), "", "");
        op.signature = _pack(new bytes(65), hex"00");
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, bytes32(0), 0), SIG_VALIDATION_FAILED);
    }

    function test_handleOps_refusesAChangedOperation() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        op.callData = abi.encodeCall(BaseAccount.execute, (recipient, 2 ether, ""));
        _expectFailedOp("AA24 signature error");
        _handle(op);
    }

    function test_handleOps_refusesAReplay() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        _expectFailedOp("AA25 invalid account nonce");
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    /// Signatures are of one account on one EntryPoint: the same operation has another hash under another.
    function test_handleOps_refusesSignaturesMadeForAnotherEntryPoint() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        EntryPoint other = new EntryPoint();
        PackedUserOperation memory op = _pay(account, 1 ether);
        assertNotEq(other.getUserOpHash(op), entryPoint.getUserOpHash(op));
        op.signature = _hybrid(aliceKey, key, other.getUserOpHash(op));
        _expectFailedOp("AA24 signature error");
        _handle(op);
    }

    // ------------------------------------------------------------------ changing the signers

    /// The option to drop ECDSA: a user operation, signed by both keys, by which the account removes its ECDSA
    /// signer. From then on a user operation carries the leanSphincs signature alone.
    function test_dropEcdsa() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        LeanFrameOnlyAccount.Signer[] memory signers = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = key.sign(account.setSignersHash(signers), 0);

        PackedUserOperation memory op = _selfOp(account, abi.encodeCall(LeanAccount.setSigners4337, (signers, proofs)));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        _assertSigners(account, signers);

        // both signatures are now one too many, and ECDSA alone is nothing
        op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory pq = key.sign(hash, 0);
        op.signature = _pack(_ecdsa(aliceKey, hash), pq);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _pack(_ecdsa(aliceKey, hash));
        _expectFailedOp("AA24 signature error");
        _handle(op);

        op.signature = _pack(pq);
        assertEq(op.signature.length, 2 + LEAN_SPHINCS_SIGNATURE);
        _handle(op);
        _logGas("handleOps, one payment from an account without ECDSA", op);
        assertEq(recipient.balance, 1 ether);
    }

    /// An account without ECDSA from the start: the factory's other list.
    function test_handleOps_deploysAnAccountWithoutEcdsa() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        address sender = factory.getAddress(signers);
        vm.deal(sender, 10 ether);

        PackedUserOperation memory op =
            _op(sender, _initCode(signers), abi.encodeCall(BaseAccount.execute, (recipient, 1 ether, "")));
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        _assertSigners(LeanAccount(payable(sender)), signers);
        assertEq(recipient.balance, 1 ether);
    }

    function test_setSigners4337_replacesTheOrderedList() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        (address guardian, uint256 guardianKey) = makeAddrAndKey("guardian");
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](3);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(guardian));
        signers[1] = _signer(leanSphincsVerifier, _publicKey(key));
        signers[2] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        bytes32 digest = account.setSignersHash(signers);
        bytes[] memory proofs = new bytes[](3);
        proofs[0] = _ecdsa(guardianKey, digest);
        proofs[1] = key.sign(digest, 0);
        proofs[2] = _ecdsa(aliceKey, digest);

        PackedUserOperation memory op = _selfOp(account, abi.encodeCall(LeanAccount.setSigners4337, (signers, proofs)));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        _assertSigners(account, signers);

        op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory ecdsa = _ecdsa(aliceKey, hash);
        bytes memory pq = key.sign(hash, 0);
        bytes memory guardianSignature = _ecdsa(guardianKey, hash);
        op.signature = _pack(ecdsa, pq, guardianSignature);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _pack(guardianSignature, pq, ecdsa);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_setSigners4337_rotatesTheLeanSphincsKey() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanSphincsSigner.Key memory next = _key("alice, second key");
        LeanAccount account = _aliceAccount(key);
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, next);
        bytes[] memory proofs = new bytes[](2);
        bytes32 digest = account.setSignersHash(signers);
        proofs[0] = _ecdsa(aliceKey, digest);
        proofs[1] = next.sign(digest, 0);

        PackedUserOperation memory op = _selfOp(account, abi.encodeCall(LeanAccount.setSigners4337, (signers, proofs)));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        // Direct EntryPoint submission works on a pre-Frames EVM, even above the ERC-7562 mempool size limit.
        assertGt(abi.encode(op).length, 8192);
        _handle(op);
        _assertSigners(account, signers);

        op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        op.signature = _hybrid(aliceKey, key, hash);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        op.signature = _hybrid(aliceKey, next, hash);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_proveSigners4337_keepsTheRotationWithinTheUserOpSizeLimit() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanSphincsSigner.Key memory next = _key("alice, second key");
        LeanFrameOnlyAccount.Signer[] memory initial = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        LeanAccount account = _create(initial);
        LeanFrameOnlyAccount.Signer[] memory signers = factory.leanSphincsSigners(next.pkSeed, next.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = next.sign(account.setSignersHash(signers), 0);

        vm.prank(bundler);
        account.proveSigners4337(signers, proofs);
        _assertSigners(account, initial);

        bytes[] memory noProofs = new bytes[](0);
        vm.prank(address(account));
        vm.expectRevert(LeanAccount.InvalidProof.selector);
        account.setSigners4337(initial, noProofs);

        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(LeanAccount.setSigners4337, (signers, noProofs)));
        op.signature = _pack(key.sign(entryPoint.getUserOpHash(op), 0));
        assertLe(abi.encode(op).length, 8192);
        _handle(op);
        _assertSigners(account, signers);

        vm.prank(address(account));
        vm.expectRevert(LeanAccount.InvalidProof.selector);
        account.setSigners4337(signers, noProofs);

        op = _pay(account, 1 ether);
        op.signature = _pack(next.sign(entryPoint.getUserOpHash(op), 0));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function test_onlyTheAccountChangesItsSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        LeanFrameOnlyAccount.Signer[] memory signers = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = key.sign(account.setSignersHash(signers), 0);

        address[4] memory callers = [address(this), address(entryPoint), address(factory), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanFrameOnlyAccount.NotSelf.selector);
            account.setSigners4337(signers, proofs);
        }
        _assertSigners(account, _hybridSigners(alice, key));
    }

    function test_setSigners4337_requiresProofFromEveryProposedKey() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        LeanAccount other = _aliceAccount(_key("another account"));
        (address guardian, uint256 guardianKey) = makeAddrAndKey("guardian");
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(guardian, key);
        bytes32 digest = account.setSignersHash(signers);
        bytes[] memory proofs = new bytes[](2);
        proofs[0] = _ecdsa(guardianKey, digest);

        vm.startPrank(address(account));
        vm.expectRevert(LeanAccount.InvalidProof.selector);
        account.setSigners4337(signers, new bytes[](1));
        vm.expectRevert(LeanAccount.InvalidProof.selector);
        account.setSigners4337(signers, proofs);
        proofs[1] = key.sign(other.setSignersHash(signers), 0);
        vm.expectRevert(LeanAccount.InvalidProof.selector);
        account.setSigners4337(signers, proofs);
        vm.stopPrank();
        _assertSigners(account, _hybridSigners(alice, key));

        proofs[1] = key.sign(digest, 0);
        vm.prank(address(account));
        account.setSigners4337(signers, proofs);
        _assertSigners(account, signers);
    }

    function test_setSigners4337_refusesAnEmptyList() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        vm.prank(address(account));
        vm.expectRevert(LeanFrameOnlyAccount.NoSigners.selector);
        account.setSigners4337(new LeanFrameOnlyAccount.Signer[](0), new bytes[](0));
        _assertSigners(account, _hybridSigners(alice, key));
    }

    /// Compare the account's digest with an independent EIP-712 encoder using the wallet's JSON format.
    function test_setSignersHash_matchesWalletTypedData() public {
        LeanFrameOnlyAccount.Signer[] memory list = _hybridSigners(alice, _key("alice"));
        LeanAccount account = _create(list);
        string memory typedData = string.concat(
            '{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Signer":[{"name":"verifier","type":"address"},{"name":"key","type":"bytes"}],',
            '"SetSigners":[{"name":"signers","type":"Signer[]"}]},"primaryType":"SetSigners",',
            '"domain":{"name":"LeanAccount","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(address(account)),
            '"},"message":{"signers":[',
            '{"verifier":"',
            vm.toString(address(list[0].verifier)),
            '","key":"',
            vm.toString(list[0].key),
            '"},',
            '{"verifier":"',
            vm.toString(address(list[1].verifier)),
            '","key":"',
            vm.toString(list[1].key),
            '"}]}}'
        );
        assertEq(account.setSignersHash(list), vm.eip712HashTypedData(typedData));
    }

    function test_setSignersHash_bindsTheAccountChainAndOrderedSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        LeanAccount other = _aliceAccount(_key("another account"));
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, key);
        bytes32 digest = account.setSignersHash(signers);
        assertNotEq(digest, other.setSignersHash(signers), "another account");
        assertNotEq(digest, account.setSignersHash(_hybridSigners(makeAddr("other signer"), key)), "another key");
        assertNotEq(digest, account.setSignersHash(factory.leanSphincsSigners(key.pkSeed, key.pkRoot)), "one signer");
        (signers[0], signers[1]) = (signers[1], signers[0]);
        assertNotEq(digest, account.setSignersHash(signers), "another order");
        (signers[0], signers[1]) = (signers[1], signers[0]);
        vm.chainId(block.chainid + 1);
        assertNotEq(digest, account.setSignersHash(signers), "another chain");
    }

    // ------------------------------------------------------------------ the code of an account

    /// The account leaves its code for other code, by a user operation all its signers have signed. It keeps its
    /// address and its signers.
    function test_upgrade() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, key);
        // other code: LeanAccount again, of another EntryPoint
        EntryPoint otherEntryPoint = new EntryPoint();
        LeanAccount other = new LeanAccount(otherEntryPoint, frameHelper);

        PackedUserOperation memory op =
            _selfOp(account, abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (address(other), "")));
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        vm.expectEmit(address(account));
        emit IERC1967.Upgraded(address(other));
        _handle(op);

        assertEq(address(uint160(uint256(vm.load(address(account), IMPLEMENTATION_SLOT)))), address(other));
        assertEq(address(account.entryPoint()), address(otherEntryPoint), "the new code runs");
        _assertSigners(account, signers);
        // and it validates for the same signers
        bytes32 userOpHash = keccak256("an operation");
        PackedUserOperation memory next;
        next.sender = address(account);
        next.signature = _hybrid(aliceKey, key, userOpHash);
        vm.prank(address(otherEntryPoint));
        assertEq(account.validateUserOp(next, userOpHash, 0), SIG_VALIDATION_SUCCESS);
    }

    /// Only the account changes its code, and only for code made to be the code of such an account.
    function test_upgrade_refusesOthersAndWhatIsNotAnImplementation() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        LeanAccount other = new LeanAccount(entryPoint, frameHelper);

        address[4] memory callers = [address(this), address(entryPoint), address(factory), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanFrameOnlyAccount.NotSelf.selector);
            account.upgradeToAndCall(address(other), "");
        }

        vm.startPrank(address(account));
        // a contract that is not an implementation; an address without code
        vm.expectRevert(abi.encodeWithSelector(ERC1967Utils.ERC1967InvalidImplementation.selector, address(counter)));
        account.upgradeToAndCall(address(counter), "");
        vm.expectRevert();
        account.upgradeToAndCall(makeAddr("nothing"), "");
        vm.stopPrank();
        assertEq(address(uint160(uint256(vm.load(address(account), IMPLEMENTATION_SLOT)))), address(implementation));

        // the implementation is not a proxy: it has no code to change
        vm.prank(address(implementation));
        vm.expectRevert(UUPSUpgradeable.UUPSUnauthorizedCallContext.selector);
        implementation.upgradeToAndCall(address(other), "");
    }

    // ------------------------------------------------------------------ the account alone

    function test_validateUserOp_rejectsAnUninitializedAccount() public {
        LeanAccount bare = LeanAccount(payable(address(new ERC1967Proxy(address(implementation), ""))));
        assertEq(_validate(bare, keccak256("an operation"), ""), SIG_VALIDATION_FAILED);
    }

    function test_onlyTheEntryPointValidatesAndExecutes() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = _hybrid(aliceKey, key, userOpHash);
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(recipient, 1 ether, "");

        address[4] memory callers = [address(this), address(account), address(factory), alice];
        for (uint256 i = 0; i < callers.length; i++) {
            bytes memory denied = abi.encodeWithSelector(
                BaseAccount.NotFromEntryPoint.selector, callers[i], address(account), address(entryPoint)
            );
            vm.expectRevert(denied);
            vm.prank(callers[i]);
            account.validateUserOp(op, userOpHash, 0);
            vm.expectRevert(denied);
            vm.prank(callers[i]);
            account.execute(recipient, 1 ether, "");
            vm.expectRevert(denied);
            vm.prank(callers[i]);
            account.executeBatch(calls);
        }
        assertEq(recipient.balance, 0);

        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, userOpHash, 0), SIG_VALIDATION_SUCCESS);
        vm.prank(address(entryPoint));
        account.execute(recipient, 1 ether, "");
        assertEq(recipient.balance, 1 ether);
    }

    /// What is not the two signatures of the hash fails validation, and does not revert it: one bit changed (one
    /// byte in 11, the two lengths among them), bytes cut or added, another hash, other keys.
    function test_validateUserOp_failsOnBadSignaturesWithoutReverting() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        bytes memory signatures = _hybrid(aliceKey, key, userOpHash);
        uint256 length = signatures.length;
        assertEq(_validate(account, userOpHash, signatures), SIG_VALIDATION_SUCCESS);

        for (uint256 at = 0; at < length; at += 11) {
            assertEq(_validate(account, userOpHash, _flipped(signatures, at, at % 8)), SIG_VALIDATION_FAILED, "a bit");
        }
        // the lengths: bytes 0 and 1, and the two after the ECDSA signature
        for (uint256 bit = 0; bit < 16; bit++) {
            assertEq(_validate(account, userOpHash, _flipped(signatures, bit / 8, bit % 8)), SIG_VALIDATION_FAILED);
            assertEq(
                _validate(account, userOpHash, _flipped(signatures, 2 + ECDSA_SIGNATURE + bit / 8, bit % 8)),
                SIG_VALIDATION_FAILED
            );
        }
        assertEq(
            _validate(account, userOpHash, _flipped(signatures, length - 1, 0)), SIG_VALIDATION_FAILED, "the last bit"
        );

        assertEq(_validate(account, userOpHash, ""), SIG_VALIDATION_FAILED, "nothing");
        assertEq(_validate(account, userOpHash, hex"00"), SIG_VALIDATION_FAILED, "half a length");
        assertEq(_validate(account, userOpHash, hex"0000"), SIG_VALIDATION_FAILED, "one empty signature");
        assertEq(_validate(account, userOpHash, hex"00000000"), SIG_VALIDATION_FAILED, "two empty signatures");
        assertEq(_validate(account, userOpHash, hex"ffff"), SIG_VALIDATION_FAILED, "a length and no bytes");
        assertEq(_validate(account, userOpHash, new bytes(length)), SIG_VALIDATION_FAILED, "zeros");
        assertEq(
            _validate(account, userOpHash, bytes.concat(signatures, hex"00")), SIG_VALIDATION_FAILED, "a byte more"
        );
        for (uint256 cut = 1; cut < length; cut += 397) {
            bytes memory shorter = bytes.concat(signatures);
            assembly ("memory-safe") {
                mstore(shorter, sub(mload(shorter), cut))
            }
            assertEq(_validate(account, userOpHash, shorter), SIG_VALIDATION_FAILED, "bytes less");
        }

        assertEq(_validate(account, keccak256("another operation"), signatures), SIG_VALIDATION_FAILED, "another hash");
        assertEq(
            _validate(account, userOpHash, _pack(_ecdsa(aliceKey, userOpHash), key.sign(userOpHash, 0x00000001))),
            SIG_VALIDATION_FAILED,
            "a leanSphincs signature of another end of message"
        );
    }

    function testFuzz_validateUserOp_failsOnAnyBytes(
        address owner,
        bytes18 pkSeed,
        bytes18 pkRoot,
        bytes32 userOpHash,
        bytes memory junk
    ) public {
        vm.assume(owner != address(0) && pkRoot != 0);
        LeanAccount account = factory.createAccount(factory.hybridSigners(owner, pkSeed, pkRoot));
        assertEq(_validate(account, userOpHash, junk), SIG_VALIDATION_FAILED);
    }

    /// Bytes of the shape of the two signatures: both verifiers run to their end, and the account refuses.
    function testFuzz_validateUserOp_failsOnAnyBytesOfTheRightShape(
        address owner,
        bytes18 pkSeed,
        bytes18 pkRoot,
        bytes32 userOpHash,
        uint256 salt
    ) public {
        vm.assume(owner != address(0) && pkRoot != 0);
        LeanAccount account = factory.createAccount(factory.hybridSigners(owner, pkSeed, pkRoot));
        bytes memory ecdsa = abi.encodePacked(
            keccak256(abi.encode(salt, "r")), keccak256(abi.encode(salt, "s")) >> 1, uint8(27 + salt % 2)
        );
        bytes memory pq;
        for (uint256 i = 0; pq.length < LEAN_SPHINCS_SIGNATURE; i++) {
            pq = bytes.concat(pq, keccak256(abi.encode(salt, i)));
        }
        assembly ("memory-safe") {
            mstore(pq, 5646)
        }
        assertEq(_validate(account, userOpHash, _pack(ecdsa, pq)), SIG_VALIDATION_FAILED);
    }

    function test_validateUserOp_paysTheEntryPointWhatIsMissing() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = _hybrid(aliceKey, key, userOpHash);

        uint256 before = address(entryPoint).balance;
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, userOpHash, 0.25 ether), SIG_VALIDATION_SUCCESS);
        assertEq(address(entryPoint).balance - before, 0.25 ether);
        assertEq(address(account).balance, 9.75 ether);
    }

    /// Validation reads the account's signers and writes nothing; the verifiers and the implementation have no
    /// storage of their own to read.
    function test_validationReadsTheSignersAndWritesNothing() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        bytes32 userOpHash = keccak256("an operation");
        bytes memory signatures = _hybrid(aliceKey, key, userOpHash);

        vm.record();
        assertEq(_validate(account, userOpHash, signatures), SIG_VALIDATION_SUCCESS);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(account));
        // eight slots: the implementation of the proxy; the length of the list; the verifier and the key (20 bytes:
        // one slot) of the ECDSA signer; the verifier and the key (36 bytes: its length, then two slots) of the
        // leanSphincs signer
        uint256 slots;
        for (uint256 i = 0; i < reads.length; i++) {
            uint256 j = 0;
            while (j < i && reads[j] != reads[i]) j++;
            if (j == i) slots++;
        }
        assertEq(slots, 8, "slots read");
        assertEq(writes.length, 0, "writes");
        address[5] memory others = [
            address(implementation),
            address(ecdsaVerifier),
            address(leanSphincsVerifier),
            address(leanSphincs),
            address(factory)
        ];
        for (uint256 i = 0; i < others.length; i++) {
            (reads, writes) = vm.accesses(others[i]);
            assertEq(reads.length + writes.length, 0, "storage of another contract");
        }
    }

    function test_receivesEtherAndTokens() public {
        LeanAccount account = factory.createAccount(_hybridSigners(alice, _key("alice")));
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(account).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(account).balance, 1 ether);

        assertTrue(account.supportsInterface(type(IERC165).interfaceId));
        assertTrue(account.supportsInterface(type(IERC721Receiver).interfaceId));
        assertTrue(account.supportsInterface(type(IERC1155Receiver).interfaceId));
        assertFalse(account.supportsInterface(0xffffffff));
        assertEq(account.onERC721Received(address(0), address(0), 0, ""), IERC721Receiver.onERC721Received.selector);
        assertEq(
            account.onERC1155Received(address(0), address(0), 0, 0, ""), IERC1155Receiver.onERC1155Received.selector
        );
    }

    /// The account can move its deposit at the EntryPoint like anything else it owns: by a user operation.
    function test_handleOps_withdrawsItsDeposit() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _aliceAccount(key);
        entryPoint.depositTo{value: 3 ether}(address(account));

        PackedUserOperation memory op = _op(
            address(account),
            "",
            abi.encodeCall(
                BaseAccount.execute,
                (address(entryPoint), 0, abi.encodeCall(entryPoint.withdrawTo, (recipient, 1 ether)))
            )
        );
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(address(account).balance, 10 ether, "the fees came from the deposit");
        assertLt(entryPoint.balanceOf(address(account)), 2 ether);
    }

    // ------------------------------------------------------------------ the reference signer

    /// The signatures of leanSphincs's reference signer (script/kat.py), each of the message
    /// userOpHash || 0x00000000 under a key of the standard profile: an account of that key alone accepts them,
    /// and a default account accepts them with Alice's ECDSA signature.
    function test_kat_theAccountAcceptsTheReferenceSigner() public {
        string memory json = vm.readFile(KAT);
        assertEq(vm.parseJsonBytes(json, ".messageSuffix"), hex"00000000");
        uint256 count;
        for (; vm.keyExistsJson(json, string.concat(".vectors[", vm.toString(count), "]")); count++) {
            string memory at = string.concat(".vectors[", vm.toString(count), "].");
            bytes18 pkSeed = bytes18(vm.parseJsonBytes(json, string.concat(at, "pkSeed")));
            bytes18 pkRoot = bytes18(vm.parseJsonBytes(json, string.concat(at, "pkRoot")));
            bytes32 userOpHash = vm.parseJsonBytes32(json, string.concat(at, "userOpHash"));
            bytes memory signature = vm.parseJsonBytes(json, string.concat(at, "signature"));
            assertEq(signature.length, LEAN_SPHINCS_SIGNATURE);

            LeanAccount account = factory.createAccount(factory.leanSphincsSigners(pkSeed, pkRoot));
            assertEq(_validate(account, userOpHash, _pack(signature)), SIG_VALIDATION_SUCCESS, "the reference signer");
            emit log_named_uint("validateUserOp, leanSphincs alone: gas of the call", vm.lastCallGas().gasTotalUsed);
            assertEq(
                _validate(account, userOpHash, _pack(_flipped(signature, 1000 * (count + 1), 0))), SIG_VALIDATION_FAILED
            );
            assertEq(
                _validate(account, bytes32(uint256(userOpHash) ^ (1 << 255)), _pack(signature)), SIG_VALIDATION_FAILED
            );

            account = factory.createAccount(factory.hybridSigners(alice, pkSeed, pkRoot));
            bytes memory both = _pack(_ecdsa(aliceKey, userOpHash), signature);
            assertEq(_validate(account, userOpHash, both), SIG_VALIDATION_SUCCESS, "with ECDSA");
            emit log_named_uint("validateUserOp, ECDSA and leanSphincs: gas of the call", vm.lastCallGas().gasTotalUsed);
        }
        assertEq(count, 3, "vectors");
    }
}
