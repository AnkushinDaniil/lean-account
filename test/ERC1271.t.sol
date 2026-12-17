// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {IPortableAccountCore as Core} from "../src/interfaces/IPortableAccountCore.sol";
import {IFrameVerifier} from "../src/interfaces/IFrameVerifier.sol";
import {IVerifier} from "../src/interfaces/IVerifier.sol";
import {SetupWallet} from "./GenericBootloader.t.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

contract ClaimOnlyVerifier is IFrameVerifier {
    function frameClaim(bytes calldata key) external pure returns (address, bytes32) {
        return (address(0x81a1), bytes32(uint256(uint160(bytes20(key)))));
    }
}

contract ERC1271Test is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    bytes4 constant VALID = IERC1271.isValidSignature.selector;
    bytes4 constant INVALID = 0xffffffff;
    bytes32 constant HASH = keccak256("application message");

    function _single() private view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
    }

    function test_defaultAccountBindsAccountChainAndHashButAllowsAnyCaller() public {
        LeanAccount account = LeanAccount(payable(factory.create(_single(), 0)));
        LeanAccount vault = LeanAccount(payable(factory.create(_single(), 1)));
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("LeanAccount"),
                keccak256("1"),
                block.chainid,
                address(account)
            )
        );
        bytes32 message = keccak256(abi.encode(keccak256("AccountMessage(bytes32 hash)"), HASH));
        bytes32 digest = keccak256(abi.encodePacked(hex"1901", domain, message));
        assertEq(account.messageHash(HASH), digest);
        bytes memory proof = _pack(_ecdsa(aliceKey, digest));
        assertEq(account.isValidSignature(HASH, proof), VALID);
        vm.prank(recipient);
        assertEq(account.isValidSignature(HASH, proof), VALID);
        assertEq(account.isValidSignature(bytes32(0), proof), INVALID);
        assertEq(account.isValidSignature(HASH, _pack(_ecdsa(aliceKey, HASH))), INVALID);
        assertEq(vault.isValidSignature(HASH, proof), INVALID);
        vm.chainId(block.chainid + 1);
        assertEq(account.isValidSignature(HASH, proof), INVALID);
    }

    function test_hybridRequiresEveryInlineProofInOrder() public {
        LeanSphincsSigner.Key memory key = _key("message");
        LeanAccount account = LeanAccount(payable(factory.create(_hybridSigners(alice, key), 0)));
        bytes32 digest = account.messageHash(HASH);
        bytes memory ecdsa = _ecdsa(aliceKey, digest);
        bytes memory pq = key.sign(digest, 0);
        bytes memory proof = _pack(ecdsa, pq);
        assertEq(account.isValidSignature(HASH, proof), VALID);
        assertEq(account.isValidSignature(HASH, _pack(ecdsa)), INVALID);
        assertEq(account.isValidSignature(HASH, _pack(pq, ecdsa)), INVALID);
        assertEq(account.isValidSignature(HASH, _pack(DUMMY_ECDSA_SIG, pq)), INVALID);
        assertEq(account.isValidSignature(HASH, _flipped(proof, proof.length - 1, 0)), INVALID);
        assertEq(account.isValidSignature(HASH, bytes.concat(proof, hex"00")), INVALID);
    }

    function test_emptyPolicyMalformedProofsAndMissingEvmVerifierReturnFailure() public {
        LeanAccount account = LeanAccount(payable(factory.deploy(keccak256(abi.encode(_single(), uint256(0))))));
        assertEq(account.isValidSignature(HASH, ""), INVALID);
        account.initializeProxy(_single(), 0);
        assertEq(account.isValidSignature(HASH, ""), INVALID);
        assertEq(account.isValidSignature(HASH, hex"01"), INVALID);
        assertEq(account.isValidSignature(HASH, hex"004100"), INVALID);

        Core.Signer[] memory list = _single();
        list[0].verifier = IVerifier(address(new ClaimOnlyVerifier()));
        LeanAccount claimOnly = new LeanAccount(list, frameHelper);
        bytes memory proof = _pack(_ecdsa(aliceKey, claimOnly.messageHash(HASH)));
        assertEq(claimOnly.isValidSignature(HASH, proof), INVALID);
    }

    function test_messageAndUserOpAreIndependentAndPaymentKeepsMessageValid() public {
        LeanAccountWith4337 account = _create(_single());
        PackedUserOperation memory op = _pay(account, 1 ether);
        bytes32 hash = entryPoint.getUserOpHash(op);
        bytes memory proof = _pack(_ecdsa(aliceKey, account.messageHash(hash)));
        op.signature = _pack(_ecdsa(aliceKey, hash));
        assertEq(account.isValidSignature(hash, op.signature), INVALID);
        assertEq(_validate(account, hash, proof), 1);
        assertEq(account.isValidSignature(hash, proof), VALID);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(account.isValidSignature(hash, proof), VALID);
    }

    function test_rotationToPqOnlyAcceptsTheRetainedProof() public {
        LeanSphincsSigner.Key memory key = _key("retained");
        LeanAccountWith4337 account = _aliceAccount(key);
        bytes32 digest = account.messageHash(HASH);
        bytes memory pq = key.sign(digest, 0);
        bytes memory hybrid = _pack(_ecdsa(aliceKey, digest), pq);
        assertEq(account.isValidSignature(HASH, hybrid), VALID);
        assertEq(account.isValidSignature(HASH, _pack(pq)), INVALID);

        Core.Signer[] memory next = _leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = key.sign(account.setSignersHash(next), 0);
        vm.prank(address(account));
        account.setSigners4337(next, proofs);

        assertEq(account.messageHash(HASH), digest);
        assertEq(account.isValidSignature(HASH, hybrid), INVALID);
        assertEq(account.isValidSignature(HASH, _pack(pq)), VALID);
    }

    function test_restoringSignerRestoresSignatureValidity() public {
        LeanAccountWith4337 account = _create(_single());
        bytes memory proof = _pack(_ecdsa(aliceKey, account.messageHash(HASH)));
        assertEq(account.isValidSignature(HASH, proof), VALID);

        (address bob, uint256 bobKey) = makeAddrAndKey("bob");
        Core.Signer[] memory next = new Core.Signer[](1);
        next[0] = _signer(ecdsaVerifier, abi.encodePacked(bob));
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _ecdsa(bobKey, account.setSignersHash(next));
        vm.prank(address(account));
        account.setSigners4337(next, proofs);
        assertEq(account.isValidSignature(HASH, proof), INVALID);

        next = _single();
        proofs[0] = _ecdsa(aliceKey, account.setSignersHash(next));
        vm.prank(address(account));
        account.setSigners4337(next, proofs);
        assertEq(account.isValidSignature(HASH, proof), VALID);
    }

    function test_messageSurvivesFailedMigrationAndRoundTripBetweenLeanWallets() public {
        LeanAccount account = LeanAccount(payable(factory.create(_single(), 0)));
        SetupWallet other = new SetupWallet();
        bytes32 digest = account.messageHash(HASH);
        bytes memory proof = _pack(_ecdsa(aliceKey, digest));
        vm.startPrank(address(account));
        vm.expectRevert(Core.SignersChanged.selector);
        account.migrate(address(other), abi.encodeCall(other.changePolicy, ()));
        assertEq(account.isValidSignature(HASH, proof), VALID);
        account.migrate(address(implementation), "");
        assertEq(account.messageHash(HASH), digest);
        assertEq(account.isValidSignature(HASH, proof), VALID);
        account.migrate(address(initialImplementation), "");
        vm.stopPrank();
        assertEq(account.updateNonce(), 2);
        assertEq(account.messageHash(HASH), digest);
        assertEq(account.isValidSignature(HASH, proof), VALID);
    }
}
