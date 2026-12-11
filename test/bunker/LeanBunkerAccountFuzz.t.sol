// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {BunkerSetup} from "../utils/BunkerSetup.sol";
import {LeanBunkerAccount} from "../../src/LeanBunkerAccount.sol";

contract DecodeHarness {
    function decodeFull(bytes calldata args) external pure returns (address next, BaseAccount.Call[] memory calls) {
        return abi.decode(args, (address, BaseAccount.Call[]));
    }
}

/// forge-config: default.fuzz.runs = 1024
contract LeanBunkerAccountFuzzTest is BunkerSetup {
    LeanBunkerAccount a;
    DecodeHarness dh = new DecodeHarness();

    function setUp() public override {
        super.setUp();
        a = _newAccount();
    }

    function _unchanged(address watch) internal view {
        assertEq(a.keys(rot), 1);
        assertEq(a.keys(emg), 1);
        if (watch != rot && watch != emg) assertEq(a.keys(watch), 0);
    }

    function _validateOrRevert(PackedUserOperation memory op) internal returns (bool reverted, uint256 vd) {
        bytes32 h = ep.getUserOpHash(op);
        vm.prank(address(ep));
        try a.validateUserOp(op, h, 0) returns (uint256 r) {
            return (false, r);
        } catch {
            return (true, 0);
        }
    }

    /// Any bytes at all as signature, with well-formed calldata: failure, never a revert, never a write.
    function testFuzz_arbitrarySignatureBytesNeverChangeState(bytes calldata sig) public {
        PackedUserOperation memory op = _op(address(a), _cd(address(0x1001), address(0xCAFE), 1, ""));
        op.signature = sig;
        bytes32 h = ep.getUserOpHash(op);
        vm.prank(address(ep));
        assertEq(a.validateUserOp(op, h, 0), 1);
        _unchanged(address(0x1001));
    }

    /// Any bytes at all as callData and signature: either failure or revert (malformed structure); state never changes.
    function testFuzz_arbitraryCallDataAndSignatureNeverChangeState(bytes calldata cd, bytes calldata sig) public {
        PackedUserOperation memory op = _op(address(a), cd);
        op.signature = sig;
        (bool reverted, uint256 vd) = _validateOrRevert(op);
        assertTrue(reverted || vd == 1);
        _unchanged(address(0x1001));
    }

    /// Well-formed but signed by a key that is not active (both signature types).
    function testFuzz_wellFormedButUnauthorisedNeverChangesState(uint256 seed, address next, bool personal) public {
        vm.assume(next != address(0));
        uint256 pk = _pkOf(seed);
        vm.assume(vm.addr(pk) != rot && vm.addr(pk) != emg);
        PackedUserOperation memory op =
            _signed(_op(address(a), _cd(next, address(0xCAFE), 1, "")), pk, personal ? PERSONAL : TYPED);
        assertEq(_validate(a, op), 1);
        _unchanged(next);
        assertEq(a.keys(next), 0);
    }

    /// A valid rotation with random next signer, chain id and signature type has exactly the specified effect: two writes.
    function testFuzz_validOperationHasExactlyTheSpecifiedEffect(
        uint256 nextSeed,
        uint64 chainId,
        bool emergency,
        bool personal
    ) public {
        vm.assume(chainId != 0);
        vm.chainId(chainId);
        uint256 signerPk = emergency ? EMG_PK : ROT_PK;
        address signer = vm.addr(signerPk);
        address next = vm.addr(_pkOf(nextSeed));
        vm.assume(next != rot && next != emg);
        PackedUserOperation memory op =
            _signed(_op(address(a), _cd(next, address(0xCAFE), 1, "")), signerPk, personal ? PERSONAL : TYPED);
        assertEq(_validate(a, op), 0);
        assertEq(a.keys(signer), 2);
        assertEq(a.keys(next), 1);
        assertEq(a.keys(emergency ? rot : emg), 1, "the other active key is untouched by validation");
    }

    /// Flipping ANY single byte of a valid 65-byte signature makes it fail, with no state change.
    function testFuzz_anySingleSignatureByteChangeInvalidates(uint256 pos, uint8 xorMask, bool personal) public {
        vm.assume(xorMask != 0);
        address next = address(0x1001);
        PackedUserOperation memory op =
            _signed(_op(address(a), _cd(next, address(0xCAFE), 1, "")), ROT_PK, personal ? PERSONAL : TYPED);
        bytes memory f = op.signature;
        f[pos % 65] = bytes1(uint8(f[pos % 65]) ^ xorMask);
        op.signature = f;
        assertEq(_validate(a, op), 1);
        _unchanged(address(0x1001));
        assertEq(a.keys(next), 0);
    }

    /// Flipping ANY single byte of the signed calldata fails (or reverts in decoding) and never changes state.
    function testFuzz_anySingleCallDataByteChangeAfterSigningInvalidates(uint256 pos, uint8 xorMask) public {
        vm.assume(xorMask != 0);
        address next = address(0x1001);
        PackedUserOperation memory op = _signed(_op(address(a), _cd(next, address(0xCAFE), 1, "")), ROT_PK);
        bytes memory cd = op.callData;
        cd[pos % cd.length] = bytes1(uint8(cd[pos % cd.length]) ^ xorMask);
        op.callData = cd;
        (bool reverted, uint256 vd) = _validateOrRevert(op);
        assertTrue(reverted || vd == 1);
        _unchanged(next);
        assertEq(a.keys(next), 0);
    }

    /// Validation decodes the same `next` the standard ABI decoder reads from the same calldata:
    /// mutate calldata, sign the mutation validly, and whenever validation succeeds the effect equals the decoder's output.
    function testFuzz_validationDecodingEqualsStandardAbiDecoding(uint256 pos, uint8 xorMask) public {
        address next = address(0x1001);
        bytes memory cd = _cd(next, address(0xCAFE), 1, hex"1234");
        cd[pos % cd.length] = bytes1(uint8(cd[pos % cd.length]) ^ xorMask);
        PackedUserOperation memory op = _signed(_op(address(a), cd), ROT_PK);
        (bool reverted, uint256 vd) = _validateOrRevert(op);
        if (reverted || vd != 0) {
            _unchanged(next);
            return;
        }
        // validation accepted: the calldata starts with the selector and its first word is the address the account authorised
        address n2 = abi.decode(_tail(cd), (address));
        assertEq(a.keys(n2), 1, "decoded next authorised");
        assertEq(a.keys(rot), n2 == rot ? uint8(1) : uint8(2));
        // and when the whole argument list also decodes, it is the same next
        try dh.decodeFull(_tail(cd)) returns (address n3, BaseAccount.Call[] memory) {
            assertEq(n3, n2);
        } catch {}
    }

    function _tail(bytes memory cd) private pure returns (bytes memory t) {
        t = new bytes(cd.length - 4);
        for (uint256 i; i < t.length; ++i) t[i] = cd[i + 4];
    }

    /// The signature is bound to the chain id.
    function testFuzz_chainIdIsBound(uint64 signedChain, uint64 otherChain) public {
        vm.assume(signedChain != 0 && otherChain != 0 && signedChain != otherChain);
        vm.chainId(signedChain);
        PackedUserOperation memory op = _signed(_op(address(a), _cd(address(0x1001), address(0xCAFE), 1, "")), ROT_PK);
        vm.chainId(otherChain);
        assertEq(_validate(a, op), 1); // the EntryPoint's hash now differs: the account recovers a stranger
        _unchanged(address(0x1001));
    }
}
