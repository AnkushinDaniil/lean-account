// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "../src/IVerifier.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {ILeanSphincs, LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";
import {Setup} from "./utils/Setup.sol";

/// The two verifiers of the accounts, and the code that runs in a validation.
contract VerifiersTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    /// The order of secp256k1.
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // ------------------------------------------------------------------ ECDSA

    function test_ecdsa_isKey() public view {
        assertTrue(ecdsaVerifier.isKey(abi.encodePacked(alice)));
        assertFalse(ecdsaVerifier.isKey(abi.encodePacked(address(0))), "the zero address");
        assertFalse(ecdsaVerifier.isKey(abi.encode(alice)), "an address in a word");
        assertFalse(ecdsaVerifier.isKey(abi.encodePacked(alice, hex"00")), "21 bytes");
        assertFalse(ecdsaVerifier.isKey(abi.encodePacked(bytes19(bytes20(alice)))), "19 bytes");
        assertFalse(ecdsaVerifier.isKey(""), "nothing");
    }

    function test_ecdsa_verify() public {
        bytes memory key = abi.encodePacked(alice);
        bytes32 hash = keccak256("an operation");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(aliceKey, hash);
        bytes memory signature = abi.encodePacked(r, s, v);
        assertTrue(ecdsaVerifier.verify(key, hash, signature));

        assertFalse(ecdsaVerifier.verify(key, keccak256("another operation"), signature), "another hash");
        assertFalse(ecdsaVerifier.verify(abi.encodePacked(makeAddr("bob")), hash, signature), "another key");
        assertFalse(ecdsaVerifier.verify(abi.encode(alice), hash, signature), "the key in a word");
        assertFalse(ecdsaVerifier.verify("", hash, signature), "no key");
        for (uint256 at = 0; at < 65; at++) {
            assertFalse(ecdsaVerifier.verify(key, hash, _flipped(signature, at, at % 8)), "a bit");
        }
        // the other signature of the same hash by the same key (n - s, the other v), which ecrecover takes: its s is
        // in the upper half
        bytes32 highS = bytes32(N - uint256(s));
        uint8 otherV = v == 27 ? 28 : 27;
        assertEq(ecrecover(hash, otherV, r, highS), alice);
        assertFalse(ecdsaVerifier.verify(key, hash, abi.encodePacked(r, highS, otherV)), "a high s");
        assertFalse(ecdsaVerifier.verify(key, hash, abi.encodePacked(r, s, uint8(v - 27))), "v of 0 or 1");
        assertFalse(ecdsaVerifier.verify(key, hash, abi.encodePacked(r, s)), "64 bytes");
        assertFalse(ecdsaVerifier.verify(key, hash, abi.encodePacked(r, s, v, hex"00")), "66 bytes");
        assertFalse(ecdsaVerifier.verify(key, hash, ""), "nothing");
        assertFalse(ecdsaVerifier.verify(key, hash, new bytes(65)), "zeros");
        // zeros recover to no address: not a signature under the zero address either
        assertFalse(ecdsaVerifier.verify(abi.encodePacked(address(0)), hash, new bytes(65)), "zeros, the zero address");
    }

    function testFuzz_ecdsa_verify(uint256 privateKey, bytes32 hash, bytes32 otherHash) public view {
        privateKey = bound(privateKey, 1, N - 1);
        vm.assume(hash != otherHash);
        bytes memory key = abi.encodePacked(vm.addr(privateKey));
        bytes memory signature = _ecdsa(privateKey, hash);
        assertTrue(ecdsaVerifier.isKey(key));
        assertTrue(ecdsaVerifier.verify(key, hash, signature));
        assertFalse(ecdsaVerifier.verify(key, otherHash, signature));
    }

    // ------------------------------------------------------------------ leanSphincs

    function test_leanSphincs_isKey() public view {
        bytes18 seed = bytes18(keccak256("seed"));
        bytes18 root = bytes18(keccak256("root"));
        assertTrue(leanSphincsVerifier.isKey(abi.encodePacked(seed, root)));
        assertTrue(leanSphincsVerifier.isKey(abi.encodePacked(bytes18(0), root)), "a zero seed is a seed");
        assertFalse(leanSphincsVerifier.isKey(abi.encodePacked(seed, bytes18(0))), "a zero root");
        assertFalse(leanSphincsVerifier.isKey(abi.encodePacked(seed, bytes17(root))), "35 bytes");
        assertFalse(leanSphincsVerifier.isKey(abi.encodePacked(seed, root, hex"00")), "37 bytes");
        assertFalse(leanSphincsVerifier.isKey(abi.encode(seed, root)), "two words");
        assertFalse(leanSphincsVerifier.isKey(""), "nothing");
    }

    /// The message is the hash, then four zero bytes: what the verifier accepts is what leanSphincs accepts for
    /// (hash, 0), and a signature of the same hash with another end is refused.
    function test_leanSphincs_verify() public view {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes memory publicKey = _publicKey(key);
        bytes32 hash = keccak256("an operation");
        bytes memory signature = key.sign(hash, 0);
        assertEq(signature.length, LEAN_SPHINCS_SIGNATURE);
        assertTrue(leanSphincs.verify(key.pkSeed, key.pkRoot, hash, 0, signature));
        assertTrue(leanSphincsVerifier.verify(publicKey, hash, signature));

        assertFalse(leanSphincsVerifier.verify(publicKey, keccak256("another operation"), signature), "another hash");
        assertFalse(leanSphincsVerifier.verify(publicKey, hash, key.sign(hash, 0x00000001)), "another end of message");
        assertFalse(leanSphincsVerifier.verify(publicKey, hash, key.sign(hash, 0x80000000)), "another end of message");
        assertFalse(leanSphincsVerifier.verify(_publicKey(_key("mallory")), hash, signature), "another key");
        assertFalse(
            leanSphincsVerifier.verify(abi.encodePacked(key.pkRoot, key.pkSeed), hash, signature), "root || seed"
        );
        assertFalse(
            leanSphincsVerifier.verify(abi.encodePacked(publicKey, hex"00"), hash, signature), "37 bytes of key"
        );
        assertFalse(leanSphincsVerifier.verify(abi.encodePacked(key.pkSeed), hash, signature), "18 bytes of key");
        assertFalse(leanSphincsVerifier.verify("", hash, signature), "no key");
        for (uint256 at = 0; at < LEAN_SPHINCS_SIGNATURE; at += 53) {
            assertFalse(leanSphincsVerifier.verify(publicKey, hash, _flipped(signature, at, at % 8)), "a bit");
        }
        assertFalse(leanSphincsVerifier.verify(publicKey, hash, bytes.concat(signature, hex"00")), "a byte more");
        assertFalse(leanSphincsVerifier.verify(publicKey, hash, ""), "nothing");
        assertFalse(leanSphincsVerifier.verify(publicKey, hash, new bytes(LEAN_SPHINCS_SIGNATURE)), "zeros");
    }

    /// The signatures of leanSphincs's reference signer (script/kat.py), each of hash || 0x00000000.
    function test_leanSphincs_verifiesTheReferenceSigner() public view {
        string memory json = vm.readFile(KAT);
        for (uint256 i = 0; i < 3; i++) {
            string memory at = string.concat(".vectors[", vm.toString(i), "].");
            bytes memory key = bytes.concat(
                vm.parseJsonBytes(json, string.concat(at, "pkSeed")),
                vm.parseJsonBytes(json, string.concat(at, "pkRoot"))
            );
            bytes32 hash = vm.parseJsonBytes32(json, string.concat(at, "userOpHash"));
            bytes memory signature = vm.parseJsonBytes(json, string.concat(at, "signature"));
            assertTrue(leanSphincsVerifier.isKey(key));
            assertTrue(leanSphincsVerifier.verify(key, hash, signature));
            assertFalse(leanSphincsVerifier.verify(key, hash, _flipped(signature, 777 * (i + 1), 3)));
        }
    }

    function test_leanSphincs_needsItsTwoVerifiers() public {
        LeanSphincsVerifier verifier = LeanSphincsVerifier(address(leanSphincsVerifier));
        assertEq(address(verifier.leanSphincs()), address(leanSphincs));
        assertEq(verifier.proofVerifier(), leanSphincsProof);
        address nothing = makeAddr("nothing");
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsVerifier.NoCode.selector, nothing));
        new LeanSphincsVerifier(ILeanSphincs(nothing), leanSphincsProof);
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsVerifier.NoCode.selector, nothing));
        new LeanSphincsVerifier(leanSphincs, nothing);
    }

    // ------------------------------------------------------------------ the claims of frame transactions

    /// ECDSA: the protocol's verifier, and the address in a word.
    function test_ecdsa_frameClaim() public view {
        (address verifier, bytes32 key) = ecdsaVerifier.frameClaim(abi.encodePacked(alice));
        assertEq(verifier, SECP256K1_VERIFIER);
        assertEq(key, bytes32(uint256(uint160(alice))));
        (verifier, key) = ecdsaVerifier.frameClaim(abi.encode(alice));
        assertEq(verifier, address(0), "not a key: no claim");
        assertEq(key, 0);
        (verifier,) = ecdsaVerifier.frameClaim("");
        assertEq(verifier, address(0));
    }

    /// leanSphincs: the verifier of PROOF frames, and the hash of the public key.
    function test_leanSphincs_frameClaim() public view {
        bytes memory publicKey = abi.encodePacked(bytes18(keccak256("seed")), bytes18(keccak256("root")));
        (address verifier, bytes32 key) = leanSphincsVerifier.frameClaim(publicKey);
        assertEq(verifier, leanSphincsProof);
        assertEq(key, keccak256(publicKey));
        (verifier, key) = leanSphincsVerifier.frameClaim(abi.encodePacked(publicKey, hex"00"));
        assertEq(verifier, address(0), "not a key: no claim");
        assertEq(key, 0);
    }

    // ------------------------------------------------------------------ the code

    /// The verifier is the file of the submodule lib/lean-sphincs that upstream measured (evm/gas.json), and the
    /// one yul/LeanSphincsProof.yul was generated from (script/yul.py pins this SHA-256).
    function test_leanSphincsIsUpstreams() public view {
        bytes32 hash = sha256(bytes(vm.readFile("lib/lean-sphincs/evm/src/LeanSphincs.sol")));
        assertEq(hash, 0x14f995ed9b5671a00c65781442a3e3b9907699c2b613ade9083929585a9beff0);
        string memory gas = vm.readFile("lib/lean-sphincs/evm/gas.json");
        assertEq(vm.parseJsonString(gas, ".verifier_sha256"), _hex(hash));
    }

    function _hex(bytes32 value) internal pure returns (string memory) {
        bytes memory digits = "0123456789abcdef";
        bytes memory out = new bytes(64);
        for (uint256 i = 0; i < 32; i++) {
            out[2 * i] = digits[uint8(value[i]) >> 4];
            out[2 * i + 1] = digits[uint8(value[i]) & 15];
        }
        return string(out);
    }

    /// The number of each instruction in the code at `a`, read in a line: the bytes a PUSH carries are skipped,
    /// and so is the metadata solc appends (with the INVALID before it).
    function _instructions(address a) internal view returns (uint256[256] memory count) {
        bytes memory code = a.code;
        uint256 end = code.length - 2 - ((uint256(uint8(code[code.length - 2])) << 8) | uint8(code[code.length - 1]));
        assertEq(uint8(code[end]), 0xa2, "the metadata: a CBOR map of two entries");
        assertEq(uint8(code[end - 1]), 0xfe, "INVALID before the metadata");
        for (uint256 i = 0; i < end - 1; i++) {
            uint8 op = uint8(code[i]);
            count[op]++;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
    }

    /// What the code of a validation may not do under ERC-7562 is not in the code that runs in one at all: no
    /// instruction that reads the block, the transaction's origin or price or a balance, none that creates a
    /// contract, no DELEGATECALL, CALLCODE, SELFDESTRUCT or INVALID, no transient storage. The verifiers have no
    /// storage; the code of the accounts has the accounts'. leanSphincs calls nothing, and never asks for the
    /// gas left.
    function test_theCodeHasNoInstructionForbiddenInValidation() public view {
        // BALANCE ORIGIN GASPRICE BLOCKHASH COINBASE TIMESTAMP NUMBER PREVRANDAO GASLIMIT SELFBALANCE BASEFEE
        // BLOBHASH BLOBBASEFEE TLOAD TSTORE CREATE CALLCODE DELEGATECALL CREATE2 INVALID SELFDESTRUCT
        uint8[21] memory forbidden = [
            0x31,
            0x32,
            0x3a,
            0x40,
            0x41,
            0x42,
            0x43,
            0x44,
            0x45,
            0x47,
            0x48,
            0x49,
            0x4a,
            0x5c,
            0x5d,
            0xf0,
            0xf2,
            0xf4,
            0xf5,
            0xfe,
            0xff
        ];
        address[4] memory contracts =
            [address(implementation), address(ecdsaVerifier), address(leanSphincsVerifier), address(leanSphincs)];
        string[4] memory names = ["LeanAccount", "EcdsaVerifier", "LeanSphincsVerifier", "LeanSphincs"];
        for (uint256 c = 0; c < contracts.length; c++) {
            uint256[256] memory count = _instructions(contracts[c]);
            for (uint256 i = 0; i < forbidden.length; i++) {
                assertEq(count[forbidden[i]], 0, string.concat(names[c], ": instruction ", vm.toString(forbidden[i])));
            }
            // SLOAD, SSTORE: the account's own signers, and nowhere else
            if (c == 0) assertGt(count[0x54] * count[0x55], 0, "the account keeps its signers");
            else assertEq(count[0x54] + count[0x55], 0, string.concat(names[c], ": storage"));
        }
        uint256[256] memory inLeanSphincs = _instructions(address(leanSphincs));
        // CALL STATICCALL GAS EXTCODESIZE EXTCODECOPY EXTCODEHASH LOG0 to LOG4
        uint8[11] memory unused = [0xf1, 0xfa, 0x5a, 0x3b, 0x3c, 0x3f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4];
        for (uint256 i = 0; i < unused.length; i++) {
            assertEq(inLeanSphincs[unused[i]], 0, string.concat("LeanSphincs: instruction ", vm.toString(unused[i])));
        }
        assertGt(inLeanSphincs[0x20], 0, "KECCAK256");
    }

    /// The factory has no storage: making an account reads and writes none of it.
    function test_theFactoryReadsAndWritesNoStorage() public {
        LeanAccount.Signer[] memory signers = _hybridSigners(alice, _key("alice"));
        vm.record();
        factory.createAccount(signers);
        factory.createAccount(signers);
        factory.getAddress(signers);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(factory));
        assertEq(reads.length + writes.length, 0);
        (reads, writes) = vm.accesses(address(implementation));
        assertEq(reads.length + writes.length, 0, "the implementation");
    }
}
