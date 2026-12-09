// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IERC721Receiver} from "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import {IERC1155Receiver} from "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";

import {ILeanSphincs, LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountFactory} from "../src/LeanAccountFactory.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

contract Counter {
    uint256 public count;

    function increment() external payable {
        count++;
    }
}

/// LeanAccount and its factory under the EntryPoint v0.9 (lib/account-abstraction), with the verifier of
/// ethereum/lean-sphincs (src/LeanSphincs.sol). The user operations are signed in the test, by
/// test/utils/LeanSphincsSigner.sol; test/fixtures/kat.json has signatures of the reference signer.
contract LeanAccountTest is Test {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    uint256 constant SIGNATURE_BYTES = 5646;
    string constant KAT = "test/fixtures/kat.json";

    EntryPoint entryPoint;
    ILeanSphincs verifier;
    LeanAccountFactory factory;
    Counter counter;

    address bundler = makeAddr("bundler");
    address payable beneficiary = payable(makeAddr("beneficiary"));
    address payable recipient = payable(makeAddr("recipient"));

    function setUp() public {
        entryPoint = new EntryPoint();
        verifier = ILeanSphincs(deployCode("LeanSphincs.sol:LeanSphincs"));
        factory = new LeanAccountFactory(entryPoint, verifier);
        counter = new Counter();
    }

    // ------------------------------------------------------------------ helpers

    /// A key of the test signer, which keeps 2^5 leaves of the top tree: 17,000 hashes to make, and 8,000 more
    /// per signature than a key that keeps them all.
    function _key(string memory label) internal pure returns (LeanSphincsSigner.Key memory) {
        return LeanSphincsSigner.keygen(keccak256(bytes(label)), 5);
    }

    function _deploy(LeanSphincsSigner.Key memory key) internal returns (LeanAccount account) {
        account = factory.createAccount(key.pkSeed, key.pkRoot);
        vm.deal(address(account), 10 ether);
    }

    function _initCode(LeanSphincsSigner.Key memory key) internal view returns (bytes memory) {
        return abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (key.pkSeed, key.pkRoot)));
    }

    /// A user operation of `sender` at its next nonce, not signed.
    function _op(address sender, bytes memory initCode, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = entryPoint.getNonce(sender, 0);
        op.initCode = initCode;
        op.callData = callData;
        // verificationGasLimit (it covers the deployment when there is an initCode) | callGasLimit
        op.accountGasLimits = bytes32((uint256(1_000_000) << 128) | 200_000);
        op.preVerificationGas = 150_000;
        // maxPriorityFeePerGas | maxFeePerGas
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
    }

    function _sign(LeanSphincsSigner.Key memory key, PackedUserOperation memory op) internal view {
        op.signature = key.sign(entryPoint.getUserOpHash(op), 0);
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
    }

    /// The gas of the last call, a handleOps of the one operation `op`, and the bytes of its calldata. Under
    /// `forge test --isolate` the call is a transaction of its own, and the gas is all of it: the 21,000, the
    /// calldata, every first access.
    function _logGas(string memory what, PackedUserOperation memory op) internal {
        uint256 gas = vm.lastCallGas().gasTotalUsed;
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        bytes memory data = abi.encodeCall(entryPoint.handleOps, (ops, beneficiary));
        uint256 zeros;
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] == 0) zeros++;
        }
        emit log_named_uint(string.concat(what, ": gas"), gas);
        emit log_named_uint(string.concat(what, ": calldata bytes"), data.length);
        emit log_named_uint(
            string.concat(what, ": calldata gas (4 a zero byte, 16 another)"), 4 * zeros + 16 * (data.length - zeros)
        );
    }

    function _expectFailedOp(string memory reason) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, reason));
    }

    /// validateUserOp as the EntryPoint calls it, on a user operation that has only a sender and a signature:
    /// the account reads nothing else of it.
    function _validate(LeanAccount account, bytes32 userOpHash, bytes memory signature)
        internal
        returns (uint256 validationData)
    {
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = signature;
        vm.prank(address(entryPoint));
        return account.validateUserOp(op, userOpHash, 0);
    }

    function _flipped(bytes memory signature, uint256 at, uint256 bit) internal pure returns (bytes memory out) {
        out = bytes.concat(signature);
        out[at] ^= bytes1(uint8(1 << bit));
    }

    // ------------------------------------------------------------------ the factory

    function test_factory_deploysAtThePredictedAddress() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        address predicted = factory.getAddress(key.pkSeed, key.pkRoot);
        assertEq(predicted.code.length, 0);

        vm.expectEmit(address(factory));
        emit LeanAccountFactory.AccountCreated(predicted, key.pkSeed, key.pkRoot);
        LeanAccount account = factory.createAccount(key.pkSeed, key.pkRoot);

        assertEq(address(account), predicted);
        assertEq(address(account.entryPoint()), address(entryPoint));
        assertEq(address(account.verifier()), address(verifier));
        assertEq(account.pkSeed(), key.pkSeed);
        assertEq(account.pkRoot(), key.pkRoot);
        assertEq(address(factory.entryPoint()), address(entryPoint));
        assertEq(address(factory.verifier()), address(verifier));
    }

    function test_factory_createAccountTwiceReturnsTheSameAccount() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount first = factory.createAccount(key.pkSeed, key.pkRoot);
        vm.recordLogs();
        LeanAccount second = factory.createAccount(key.pkSeed, key.pkRoot);
        assertEq(address(first), address(second));
        assertEq(vm.getRecordedLogs().length, 0, "no second AccountCreated");
    }

    function test_factory_oneAccountPerKey() public view {
        bytes18 seed = bytes18(keccak256("seed"));
        bytes18 root = bytes18(keccak256("root"));
        address account = factory.getAddress(seed, root);
        assertNotEq(account, factory.getAddress(bytes18(uint144(seed) ^ 1), root));
        assertNotEq(account, factory.getAddress(seed, bytes18(uint144(root) ^ 1)));
        assertNotEq(account, factory.getAddress(root, seed));
    }

    function test_factory_refusesAZeroRoot() public {
        bytes18 seed = bytes18(keccak256("seed"));
        vm.expectRevert(LeanAccount.ZeroRoot.selector);
        factory.getAddress(seed, 0);
        vm.expectRevert(LeanAccount.ZeroRoot.selector);
        factory.createAccount(seed, 0);
        vm.expectRevert(LeanAccount.ZeroRoot.selector);
        new LeanAccount(entryPoint, verifier, seed, 0);
    }

    /// A half of the key is 18 bytes at the start of its word. A word with anything in its 14 other bytes is not
    /// a `bytes18`: the call reverts, so no account is made for a key the verifier would refuse for ever.
    function test_factory_refusesAKeyWordWithBytesAfterThe18() public {
        bytes32 seed = bytes32(bytes18(keccak256("seed")));
        bytes32 root = bytes32(bytes18(keccak256("root")));
        bytes4[2] memory selectors = [factory.createAccount.selector, factory.getAddress.selector];
        for (uint256 i = 0; i < 2; i++) {
            (bool ok,) = address(factory).call(abi.encodeWithSelector(selectors[i], seed, root));
            assertTrue(ok, "a clean key");
            (ok,) = address(factory).call(abi.encodeWithSelector(selectors[i], seed | bytes32(uint256(1)), root));
            assertFalse(ok, "a byte after the seed");
            (ok,) = address(factory).call(abi.encodeWithSelector(selectors[i], seed, root | bytes32(uint256(1) << 111)));
            assertFalse(ok, "a byte after the root");
        }
    }

    function test_factory_refusesAVerifierWithoutCode() public {
        vm.expectRevert(LeanAccountFactory.NoVerifier.selector);
        new LeanAccountFactory(entryPoint, ILeanSphincs(makeAddr("no verifier")));
    }

    // ------------------------------------------------------------------ user operations, through the EntryPoint

    /// The first user operation of a key deploys its account (initCode) and makes a payment.
    function test_handleOps_deploysTheAccountAndExecutes() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        address sender = factory.getAddress(key.pkSeed, key.pkRoot);
        vm.deal(sender, 10 ether);

        PackedUserOperation memory op =
            _op(sender, _initCode(key), abi.encodeCall(BaseAccount.execute, (recipient, 1 ether, "")));
        _sign(key, op);
        assertEq(op.signature.length, SIGNATURE_BYTES);
        bytes32 userOpHash = entryPoint.getUserOpHash(op);

        vm.expectEmit(true, true, true, false, address(entryPoint));
        emit IEntryPoint.UserOperationEvent(userOpHash, sender, address(0), 0, true, 0, 0);
        _handle(op);
        _logGas("handleOps, the account deployed and one payment", op);

        assertGt(sender.code.length, 0, "deployed");
        assertEq(LeanAccount(payable(sender)).pkRoot(), key.pkRoot);
        assertEq(recipient.balance, 1 ether);
        assertEq(entryPoint.getNonce(sender, 0), 1);
        assertGt(beneficiary.balance, 0, "the bundler is paid");
        assertEq(sender.balance + recipient.balance + beneficiary.balance + entryPoint.balanceOf(sender), 10 ether);
    }

    function test_handleOps_executeAndExecuteBatch() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _deploy(key);

        PackedUserOperation memory op = _op(
            address(account),
            "",
            abi.encodeCall(BaseAccount.execute, (address(counter), 0, abi.encodeCall(Counter.increment, ())))
        );
        _sign(key, op);
        _handle(op);
        _logGas("handleOps, one call", op);
        assertEq(counter.count(), 1);

        BaseAccount.Call[] memory calls = new BaseAccount.Call[](3);
        calls[0] = BaseAccount.Call(address(counter), 0, abi.encodeCall(Counter.increment, ()));
        calls[1] = BaseAccount.Call(address(counter), 1 wei, abi.encodeCall(Counter.increment, ()));
        calls[2] = BaseAccount.Call(recipient, 2 ether, "");
        op = _op(address(account), "", abi.encodeCall(BaseAccount.executeBatch, (calls)));
        assertEq(op.nonce, 1);
        _sign(key, op);
        _handle(op);
        assertEq(counter.count(), 3);
        assertEq(address(counter).balance, 1 wei);
        assertEq(recipient.balance, 2 ether);
        assertEq(entryPoint.getNonce(address(account), 0), 2);
    }

    /// The account can move its deposit at the EntryPoint like anything else it owns: by a user operation.
    function test_handleOps_withdrawsItsDeposit() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _deploy(key);
        entryPoint.depositTo{value: 3 ether}(address(account));

        PackedUserOperation memory op = _op(
            address(account),
            "",
            abi.encodeCall(
                BaseAccount.execute,
                (address(entryPoint), 0, abi.encodeCall(entryPoint.withdrawTo, (recipient, 1 ether)))
            )
        );
        _sign(key, op);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
        assertEq(address(account).balance, 10 ether, "the fees came from the deposit");
        assertLt(entryPoint.balanceOf(address(account)), 2 ether);
    }

    function test_handleOps_refusesAnotherKey() public {
        LeanAccount account = _deploy(_key("alice"));
        PackedUserOperation memory op =
            _op(address(account), "", abi.encodeCall(BaseAccount.execute, (recipient, 1 ether, "")));
        _sign(_key("mallory"), op);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(recipient.balance, 0);
    }

    function test_handleOps_refusesAChangedOperation() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _deploy(key);
        PackedUserOperation memory op =
            _op(address(account), "", abi.encodeCall(BaseAccount.execute, (recipient, 1 ether, "")));
        _sign(key, op);
        op.callData = abi.encodeCall(BaseAccount.execute, (recipient, 2 ether, ""));
        _expectFailedOp("AA24 signature error");
        _handle(op);
    }

    function test_handleOps_refusesAReplay() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _deploy(key);
        PackedUserOperation memory op =
            _op(address(account), "", abi.encodeCall(BaseAccount.execute, (recipient, 1 ether, "")));
        _sign(key, op);
        _handle(op);
        _expectFailedOp("AA25 invalid account nonce");
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    /// A signature is of one account on one EntryPoint: the same key under another EntryPoint has another
    /// account, and the same operation another hash.
    function test_handleOps_refusesASignatureMadeForAnotherEntryPoint() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _deploy(key);
        EntryPoint other = new EntryPoint();
        LeanAccountFactory otherFactory = new LeanAccountFactory(other, verifier);
        assertNotEq(otherFactory.getAddress(key.pkSeed, key.pkRoot), address(account));

        PackedUserOperation memory op =
            _op(address(account), "", abi.encodeCall(BaseAccount.execute, (recipient, 1 ether, "")));
        assertNotEq(other.getUserOpHash(op), entryPoint.getUserOpHash(op));
        op.signature = key.sign(other.getUserOpHash(op), 0);
        _expectFailedOp("AA24 signature error");
        _handle(op);
    }

    // ------------------------------------------------------------------ the account alone

    function test_onlyTheEntryPointValidatesAndExecutes() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _deploy(key);
        bytes32 userOpHash = keccak256("an operation");
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = key.sign(userOpHash, 0);
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(recipient, 1 ether, "");

        address[3] memory callers = [address(this), address(account), address(factory)];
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

    /// What is not a signature of the hash under the account's key fails validation, and does not revert it:
    /// one bit changed (one byte in 11 of the signature, and its first and last), another length, another hash,
    /// another key, and the same hash with another end of message.
    function test_validateUserOp_failsOnABadSignatureWithoutReverting() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _deploy(key);
        bytes32 userOpHash = keccak256("an operation");
        bytes memory signature = key.sign(userOpHash, 0);
        assertEq(_validate(account, userOpHash, signature), SIG_VALIDATION_SUCCESS);

        for (uint256 at = 0; at < SIGNATURE_BYTES; at += 11) {
            assertEq(_validate(account, userOpHash, _flipped(signature, at, at % 8)), SIG_VALIDATION_FAILED, "a bit");
        }
        assertEq(_validate(account, userOpHash, _flipped(signature, 0, 7)), SIG_VALIDATION_FAILED, "the first bit");
        assertEq(
            _validate(account, userOpHash, _flipped(signature, SIGNATURE_BYTES - 1, 0)),
            SIG_VALIDATION_FAILED,
            "the last bit"
        );

        assertEq(_validate(account, userOpHash, ""), SIG_VALIDATION_FAILED, "no signature");
        assertEq(_validate(account, userOpHash, bytes.concat(signature, hex"00")), SIG_VALIDATION_FAILED, "a byte more");
        bytes memory shorter = bytes.concat(signature);
        assembly ("memory-safe") {
            mstore(shorter, sub(mload(shorter), 1))
        }
        assertEq(_validate(account, userOpHash, shorter), SIG_VALIDATION_FAILED, "a byte less");
        assertEq(_validate(account, userOpHash, new bytes(SIGNATURE_BYTES)), SIG_VALIDATION_FAILED, "zeros");

        assertEq(_validate(account, keccak256("another operation"), signature), SIG_VALIDATION_FAILED, "another hash");
        assertEq(
            _validate(account, bytes32(uint256(userOpHash) ^ 1), signature), SIG_VALIDATION_FAILED, "a bit of the hash"
        );
        assertEq(
            _validate(account, userOpHash, _key("mallory").sign(userOpHash, 0)), SIG_VALIDATION_FAILED, "another key"
        );
        assertEq(_validate(account, userOpHash, key.sign(userOpHash, 0x00000001)), SIG_VALIDATION_FAILED, "another end");
    }

    /// The message of a user operation is its hash, then four zero bytes.
    function test_theMessageIsTheHashThenFourZeroBytes() public view {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes32 userOpHash = keccak256("an operation");
        bytes memory signature = key.sign(userOpHash, 0);
        assertTrue(verifier.verify(key.pkSeed, key.pkRoot, userOpHash, 0, signature));
        assertFalse(verifier.verify(key.pkSeed, key.pkRoot, userOpHash, bytes4(0x00000001), signature));
        assertFalse(verifier.verify(key.pkSeed, key.pkRoot, userOpHash, bytes4(0x80000000), signature));
    }

    function testFuzz_validateUserOp_failsOnAnyBytes(
        bytes18 pkSeed,
        bytes18 pkRoot,
        bytes32 userOpHash,
        bytes memory junk
    ) public {
        vm.assume(pkRoot != 0);
        LeanAccount account = factory.createAccount(pkSeed, pkRoot);
        assertEq(_validate(account, userOpHash, junk), SIG_VALIDATION_FAILED);
    }

    /// Bytes of the length of a signature: the verifier runs to its end, and refuses.
    function testFuzz_validateUserOp_failsOnAnyBytesOfTheRightLength(
        bytes18 pkSeed,
        bytes18 pkRoot,
        bytes32 userOpHash,
        uint256 salt
    ) public {
        vm.assume(pkRoot != 0);
        LeanAccount account = factory.createAccount(pkSeed, pkRoot);
        bytes memory junk = new bytes(SIGNATURE_BYTES);
        for (uint256 i = 0; i < SIGNATURE_BYTES; i += 32) {
            bytes32 word = keccak256(abi.encode(salt, i));
            assembly ("memory-safe") {
                mstore(add(add(junk, 32), i), word)
            }
        }
        // the last word runs 18 bytes over the 5,646: it wrote into free memory, and the length is unchanged
        assertEq(junk.length, SIGNATURE_BYTES);
        assertEq(_validate(account, userOpHash, junk), SIG_VALIDATION_FAILED);
    }

    function test_validateUserOp_paysTheEntryPointWhatIsMissing() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _deploy(key);
        bytes32 userOpHash = keccak256("an operation");
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = key.sign(userOpHash, 0);

        uint256 before = address(entryPoint).balance;
        vm.prank(address(entryPoint));
        assertEq(account.validateUserOp(op, userOpHash, 0.25 ether), SIG_VALIDATION_SUCCESS);
        assertEq(address(entryPoint).balance - before, 0.25 ether);
        assertEq(address(account).balance, 9.75 ether);
    }

    /// The account has no storage: the key, the verifier and the EntryPoint are in its code.
    function test_theAccountReadsAndWritesNoStorage() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanAccount account = _deploy(key);
        bytes32 userOpHash = keccak256("an operation");
        bytes memory signature = key.sign(userOpHash, 0);

        vm.record();
        assertEq(_validate(account, userOpHash, signature), SIG_VALIDATION_SUCCESS);
        vm.prank(address(entryPoint));
        account.execute(recipient, 1 ether, "");
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(account));
        assertEq(reads.length, 0, "reads");
        assertEq(writes.length, 0, "writes");
        (reads, writes) = vm.accesses(address(verifier));
        assertEq(reads.length + writes.length, 0, "the verifier");
    }

    function test_receivesEtherAndTokens() public {
        LeanAccount account = factory.createAccount(bytes18(keccak256("seed")), bytes18(keccak256("root")));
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

    // ------------------------------------------------------------------ the code

    /// src/LeanSphincs.sol is the verifier of github.com/ethereum/lean-sphincs at 43aca8f, byte for byte: this is
    /// its SHA-256 there (evm/gas.json, verifier_sha256).
    function test_theVerifierIsUpstreams() public view {
        assertEq(
            sha256(bytes(vm.readFile("src/LeanSphincs.sol"))),
            0x48fb924fb3f10990d806cce451a58908f32fcb9cd179ba8b084c0aace871bead
        );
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

    /// What the code of a validation may not do under ERC-7562, and what an account without storage does not
    /// do, is not in the code of the account or of the verifier at all: no instruction that reads the block,
    /// the transaction's origin or price or a balance, none that reads or writes storage (transient too), none
    /// that creates a contract, no DELEGATECALL, CALLCODE, SELFDESTRUCT or INVALID. The verifier calls nothing,
    /// reads no other code, logs nothing and never asks for the gas left.
    function test_theCodeHasNoInstructionForbiddenInValidation() public {
        LeanAccount account = factory.createAccount(bytes18(keccak256("seed")), bytes18(keccak256("root")));
        // BALANCE ORIGIN GASPRICE BLOCKHASH COINBASE TIMESTAMP NUMBER PREVRANDAO GASLIMIT SELFBALANCE BASEFEE
        // BLOBHASH BLOBBASEFEE SLOAD SSTORE TLOAD TSTORE CREATE CALLCODE DELEGATECALL CREATE2 INVALID SELFDESTRUCT
        uint8[23] memory forbidden = [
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
            0x54,
            0x55,
            0x5c,
            0x5d,
            0xf0,
            0xf2,
            0xf4,
            0xf5,
            0xfe,
            0xff
        ];
        uint256[256] memory inAccount = _instructions(address(account));
        uint256[256] memory inVerifier = _instructions(address(verifier));
        for (uint256 i = 0; i < forbidden.length; i++) {
            assertEq(
                inAccount[forbidden[i]], 0, string.concat("in the account, instruction ", vm.toString(forbidden[i]))
            );
            assertEq(
                inVerifier[forbidden[i]], 0, string.concat("in the verifier, instruction ", vm.toString(forbidden[i]))
            );
        }
        // CALL STATICCALL GAS EXTCODESIZE EXTCODECOPY EXTCODEHASH LOG0 to LOG4
        uint8[11] memory unused = [0xf1, 0xfa, 0x5a, 0x3b, 0x3c, 0x3f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4];
        for (uint256 i = 0; i < unused.length; i++) {
            assertEq(inVerifier[unused[i]], 0, string.concat("in the verifier, instruction ", vm.toString(unused[i])));
        }
        // the scan sees what is there: the account calls (the EntryPoint, its targets) and asks the verifier
        assertGt(inAccount[0xf1], 0, "CALL");
        assertGt(inAccount[0xfa], 0, "STATICCALL");
        assertGt(inVerifier[0x20], 0, "KECCAK256");
    }

    /// The factory has no storage either: making an account reads and writes none of it.
    function test_theFactoryReadsAndWritesNoStorage() public {
        vm.record();
        factory.createAccount(bytes18(keccak256("seed")), bytes18(keccak256("root")));
        factory.createAccount(bytes18(keccak256("seed")), bytes18(keccak256("root")));
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(factory));
        assertEq(reads.length + writes.length, 0);
    }

    // ------------------------------------------------------------------ the reference signer

    /// The signatures of leanSphincs's reference signer (script/kat.py), each of the message
    /// userOpHash || 0x00000000 under a key of the standard profile.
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
            assertEq(vm.parseJsonBytes(json, string.concat(at, "pkSeed")).length, 18);
            assertEq(vm.parseJsonBytes(json, string.concat(at, "pkRoot")).length, 18);
            assertEq(signature.length, SIGNATURE_BYTES);

            LeanAccount account = factory.createAccount(pkSeed, pkRoot);
            vm.prank(address(entryPoint));
            PackedUserOperation memory op;
            op.sender = address(account);
            op.signature = signature;
            assertEq(
                account.validateUserOp(op, userOpHash, 0), SIG_VALIDATION_SUCCESS, "a signature of the reference signer"
            );
            emit log_named_uint("validateUserOp: gas of the call", vm.lastCallGas().gasTotalUsed);

            assertEq(_validate(account, userOpHash, _flipped(signature, 1000 * (count + 1), 0)), SIG_VALIDATION_FAILED);
            assertEq(_validate(account, bytes32(uint256(userOpHash) ^ (1 << 255)), signature), SIG_VALIDATION_FAILED);
        }
        assertEq(count, 3, "vectors");
    }
}
