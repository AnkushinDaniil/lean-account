// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {Initializable} from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {BunkerSetup} from "../utils/BunkerSetup.sol";
import {LeanBunkerAccount} from "../../src/LeanBunkerAccount.sol";
import {LeanBunkerAccountFactory} from "../../src/LeanBunkerAccountFactory.sol";
import {Reverter, TestToken, TestAccountV2, NotAnAccount} from "../utils/BunkerTestAccounts.sol";

/// Real EntryPoint v0.9.0, real LeanBunkerAccount behind the real factory/proxy.
/// forge-config: default.fuzz.runs = 1024
contract LeanBunkerAccountTest is BunkerSetup {
    LeanBunkerAccount a;
    address n1 = address(0x1001);
    address n2 = address(0x1002);
    address n3 = address(0x1003);

    function setUp() public override {
        super.setUp();
        a = _newAccount();
    }

    function _failedOp(string memory reason) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, reason));
    }

    function _assertUntouched() internal view {
        assertEq(a.keys(rot), 1);
        assertEq(a.keys(emg), 1);
        assertEq(a.keys(n1), 0);
        assertEq(a.keys(n2), 0);
    }

    // ============================================================ initialisation and factory

    function test_init_setsAllKeysActive() public view {
        assertEq(a.keys(rot), 1);
        assertEq(a.keys(emg), 1);
        assertEq(a.keys(address(0xdead)), 0);
    }

    /// The keys and the registered hashes are at the ERC-7201 namespace `bunker.storage.Account`, as in the
    /// implementation this one was ported from: a change of the name of the account does not move them.
    function test_storage_keysAndHashesAreAtTheBunkerNamespace() public {
        bytes32 base = keccak256(abi.encode(uint256(keccak256("bunker.storage.Account")) - 1)) & ~bytes32(uint256(0xff));
        assertEq(base, 0x0f2bcd2587afdbd855ad533b9b25471ecbec1fcf7a330f019d0cc94645445f00, "the namespace");
        // struct AccountStorage { mapping(address => uint8) keys; mapping(bytes32 => bool) signed; }
        assertEq(uint256(vm.load(address(a), keccak256(abi.encode(rot, base)))), 1, "keys[rot] at slot 0");
        assertEq(uint256(vm.load(address(a), keccak256(abi.encode(address(0x1001), base)))), 0);

        _rotate(a, ROT_PK, n1);
        assertEq(uint256(vm.load(address(a), keccak256(abi.encode(rot, base)))), 2, "retired");
        assertEq(uint256(vm.load(address(a), keccak256(abi.encode(n1, base)))), 1, "authorised");

        bytes32 h = keccak256("registered");
        _handle(_rotOp(a, EMG_PK, n2, address(a), 0, abi.encodeCall(LeanBunkerAccount.addSignedHash, (h))));
        assertEq(
            uint256(vm.load(address(a), keccak256(abi.encode(h, bytes32(uint256(base) + 1))))), 1, "signed at slot 1"
        );
    }

    function test_init_rejectsEmptyZeroAndDuplicate() public {
        vm.expectRevert(LeanBunkerAccount.NoInitialKeys.selector);
        factory.createAccount(new address[](0), SALT);
        address[] memory k = new address[](2);
        k[0] = rot;
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.InvalidKey.selector, address(0)));
        factory.createAccount(k, SALT);
        k[1] = rot;
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.InvalidKey.selector, rot));
        factory.createAccount(k, SALT);
    }

    function test_init_cannotRunTwiceAndImplementationCannotBeInitialised() public {
        address[] memory k = new address[](1);
        k[0] = address(0xCAFE);
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        a.initialize(k);
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(k);
        assertEq(a.keys(address(0xCAFE)), 0);
    }

    function testFuzz_init_distinctNonzeroKeysAllActive(address x, address y, address z) public {
        vm.assume(x != address(0) && y != address(0) && z != address(0) && x != y && y != z && x != z);
        address[] memory k = new address[](3);
        (k[0], k[1], k[2]) = (x, y, z);
        LeanBunkerAccount acct = LeanBunkerAccount(payable(factory.createAccount(k, bytes32(uint256(99)))));
        assertEq(acct.keys(x) + acct.keys(y) + acct.keys(z), 3);
    }

    function test_factory_addressIsDeterministicIdempotentAndCommitsToKeys() public {
        address predicted = factory.getAddress(_initKeys(), bytes32(uint256(5)));
        assertEq(predicted.code.length, 0);
        assertEq(factory.createAccount(_initKeys(), bytes32(uint256(5))), predicted);
        vm.recordLogs();
        assertEq(factory.createAccount(_initKeys(), bytes32(uint256(5))), predicted);
        assertEq(vm.getRecordedLogs().length, 0, "idempotent: no second creation");
        address[] memory other = _initKeys();
        other[1] = address(0x1234);
        assertTrue(factory.getAddress(other, bytes32(uint256(5))) != predicted);
        assertTrue(factory.getAddress(_initKeys(), bytes32(uint256(6))) != predicted);
        vm.expectRevert(
            abi.encodeWithSelector(LeanBunkerAccountFactory.ImplementationHasNoCode.selector, address(0xABCD))
        );
        new LeanBunkerAccountFactory(address(0xABCD));
    }

    function test_firstUserOpDeploysAccountAndRotates() public {
        bytes32 salt = bytes32(uint256(55));
        address predicted = factory.getAddress(_initKeys(), salt);
        ep.depositTo{value: 1 ether}(predicted);
        PackedUserOperation memory op = _op(predicted, _cd(n1, address(0xCAFE), 1, ""));
        op.initCode = abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (_initKeys(), salt)));
        vm.deal(predicted, 1 ether);
        _handle(_signed(op, ROT_PK));
        assertEq(LeanBunkerAccount(payable(predicted)).keys(rot), 2);
        assertEq(LeanBunkerAccount(payable(predicted)).keys(n1), 1);
    }

    function test_prefundIsPaidFromAccountEthWhenNoDeposit() public {
        LeanBunkerAccount b = LeanBunkerAccount(payable(factory.createAccount(_initKeys(), bytes32(uint256(77)))));
        vm.deal(address(b), 1 ether); // no EntryPoint deposit: validation pays missingAccountFunds from the balance
        _handle(_rotOp(b, ROT_PK, n1, address(0xCAFE), 1, ""));
        assertEq(b.keys(n1), 1);
        assertGt(ep.balanceOf(address(b)), 0);
    }

    /// Standard ERC-4337 onboarding: the predicted address holds ETH only (EntryPoint deposit is zero), and the first authenticated
    /// operation deploys the account (initCode), executes application logic, pays the prefund from the account's own balance and
    /// rotates. Inherited `BaseAccount._payPrefund` does the payment (v0.9.0, not overridden), so no explicit deposit is needed.
    function test_counterfactualDeploymentWithNativeBalancePrefundOnly() public {
        bytes32 salt = bytes32(uint256(2026));
        address predicted = factory.getAddress(_initKeys(), salt);
        TestToken token = new TestToken();
        address recipient = address(0xA11CE5);

        uint256 funded = 1 ether;
        vm.deal(predicted, funded); // native balance only
        assertEq(predicted.code.length, 0, "not deployed yet");
        assertEq(ep.balanceOf(predicted), 0, "no EntryPoint deposit");

        PackedUserOperation memory op =
            _op(predicted, _cd(n1, address(token), 0, abi.encodeCall(TestToken.mint, (recipient, 42))));
        op.initCode = abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (_initKeys(), salt)));
        op.accountGasLimits = bytes32(abi.encodePacked(uint128(2_000_000), uint128(1_000_000))); // verification covers the deployment
        op = _signed(op, ROT_PK);

        vm.recordLogs();
        _handle(op);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        LeanBunkerAccount b = LeanBunkerAccount(payable(predicted));
        // deployment happened at the predicted address
        assertGt(predicted.code.length, 0, "deployed");
        // application execution really ran
        assertEq(token.balanceOf(recipient), 42, "application call executed");
        // key state: initial signer retired, replacement active, emergency key untouched
        assertEq(b.keys(rot), 2, "initial signing key retired");
        assertEq(b.keys(n1), 1, "replacement active");
        assertEq(b.keys(emg), 1, "emergency key preserved");

        // the operation succeeded and was paid for by the account
        bool ok;
        uint256 actualGasCost;
        bool sawDeployed;
        for (uint256 i; i < logs.length; ++i) {
            if (
                logs[i].topics[0]
                    == keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
            ) {
                (, ok, actualGasCost,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                assertEq(address(uint160(uint256(logs[i].topics[2]))), predicted, "sender");
                assertEq(address(uint160(uint256(logs[i].topics[3]))), address(0), "no paymaster");
            }
            if (logs[i].topics[0] == keccak256("AccountDeployed(bytes32,address,address,address)")) sawDeployed = true;
        }
        assertTrue(ok, "UserOperation succeeded");
        assertTrue(sawDeployed, "EntryPoint reported the deployment");
        assertGt(actualGasCost, 0);
        // conservation: nothing but gas left the account (the call sent no value); the unspent prefund remains as a deposit
        assertEq(
            predicted.balance + ep.balanceOf(predicted) + actualGasCost, funded, "gas paid from the account's funds"
        );
        assertLt(predicted.balance, funded, "native balance was used for the prefund");
        assertGt(ep.balanceOf(predicted), 0, "unspent prefund credited as deposit");
    }

    /// The account takes its deposit back from the EntryPoint by a call of its own, inside an authenticated operation.
    function test_withdrawsItsDeposit() public {
        address payable to = payable(makeAddr("withdrawTo"));
        uint256 before = a.getDeposit();
        PackedUserOperation memory op =
            _rotOp(a, ROT_PK, n1, address(ep), 0, abi.encodeWithSignature("withdrawTo(address,uint256)", to, 1 ether));
        _handle(op);
        assertEq(to.balance, 1 ether, "the deposit reached the recipient");
        assertLt(a.getDeposit(), before - 1 ether + 1, "the deposit fell by the withdrawal and the gas");
        assertEq(a.keys(n1), 1);
    }

    /// A signature over the hash of another EntryPoint's domain is not one of this EntryPoint's operation.
    function test_signature_madeForAnotherEntryPointIsRefused() public {
        EntryPoint other = new EntryPoint();
        PackedUserOperation memory op = _op(address(a), _cd(n1, address(0xCAFE), 1, ""));
        op.signature = _sigOver(ROT_PK, other.getUserOpHash(op), TYPED);
        assertTrue(other.getUserOpHash(op) != ep.getUserOpHash(op), "the hash binds the EntryPoint");
        _failedOp("AA24 signature error");
        _handle(op);
        _assertUntouched();
    }

    function test_receiveAndDeposit() public {
        (bool ok,) = address(a).call{value: 1 ether}("");
        assertTrue(ok);
        a.addDeposit{value: 0.5 ether}();
        assertEq(a.getDeposit(), 10.5 ether);
    }

    // ============================================================ rotation (validation time)

    function test_rotation_retiresSignerAuthorisesNextAndExecutes() public {
        vm.recordLogs();
        _rotate(a, ROT_PK, n1);
        (bool ok,) = _lastSuccess();
        assertTrue(ok, "execution succeeded");
        assertEq(a.keys(rot), 2, "signer retired");
        assertEq(a.keys(n1), 1, "next authorised");
        assertEq(a.keys(emg), 1, "other key untouched");
        assertEq(address(0xCAFE).balance, 1);
    }

    function test_rotation_chainOfRotationsAlwaysLeavesExactlyOneRotatingKeyActive() public {
        uint256 pk = ROT_PK;
        address prev = rot;
        for (uint256 i = 1; i <= 6; ++i) {
            uint256 nextPk = _pkOf(i);
            address next = vm.addr(nextPk);
            _rotate(a, pk, next);
            assertEq(a.keys(prev), 2);
            assertEq(a.keys(next), 1);
            assertEq(a.keys(emg), 1);
            pk = nextPk;
            prev = next;
        }
    }

    function test_rotation_oldKeyAndOldSignatureAreDead() public {
        PackedUserOperation memory op = _rotOp(a, ROT_PK, n1, address(0xCAFE), 1, "");
        _handle(op);
        _failedOp("AA25 invalid account nonce");
        _handle(op); // replay: nonce consumed
        PackedUserOperation memory again = _rotOp(a, ROT_PK, n2, address(0xCAFE), 1, ""); // retired key
        _failedOp("AA24 signature error");
        _handle(again);
        assertEq(a.keys(n2), 0, "failed authentication changed nothing");
    }

    function test_rotation_persistsWhenExecutionReverts() public {
        vm.recordLogs();
        _handle(_rotOp(a, ROT_PK, n1, address(new Reverter()), 0, abi.encodeCall(Reverter.boom, ())));
        (bool ok, bytes memory why) = _lastSuccess();
        assertFalse(ok, "execution reverted");
        assertGt(why.length, 0);
        assertEq(a.keys(rot), 2, "rotation persisted");
        assertEq(a.keys(n1), 1);
    }

    function test_rotation_persistsWhenExecutionRunsOutOfGas() public {
        PackedUserOperation memory op = _op(address(a), _cd(n1, address(this), 0, abi.encodeCall(this.burnGas, ())));
        op.accountGasLimits = bytes32(abi.encodePacked(uint128(1_000_000), uint128(60_000)));
        vm.recordLogs();
        _handle(_signed(op, ROT_PK));
        (bool ok,) = _lastSuccess();
        assertFalse(ok, "execution ran out of gas");
        assertEq(a.keys(rot), 2);
        assertEq(a.keys(n1), 1);
    }

    function burnGas() external pure {
        for (uint256 i; i < type(uint256).max; ++i) {}
    }

    function test_rotation_persistsWhenABatchFailsMidway() public {
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](2);
        calls[0] = BaseAccount.Call(address(0xF001), 0.1 ether, "");
        calls[1] = BaseAccount.Call(address(new Reverter()), 0, abi.encodeCall(Reverter.boom, ()));
        vm.recordLogs();
        _handle(_signed(_op(address(a), _cd(n1, calls)), ROT_PK));
        (bool ok,) = _lastSuccess();
        assertFalse(ok);
        assertEq(address(0xF001).balance, 0, "batch is atomic");
        assertEq(a.keys(rot), 2, "rotation persisted");
        assertEq(a.keys(n1), 1);
    }

    function test_rotation_revertedBundleTransactionRollsBackRotation() public {
        // documented EVM property: if the whole handleOps transaction reverts, validation-time writes revert with it.
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _rotOp(a, ROT_PK, n1, address(0xCAFE), 1, "");
        ops[1] = _op(address(a), _cd(n2, address(0xCAFE), 1, ""));
        ops[1].nonce = ep.getNonce(address(a), 0) + 1;
        ops[1] = _signed(ops[1], _pkOf(9)); // not an authorised key
        vm.prank(bundler, bundler);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        ep.handleOps(ops, beneficiary);
        assertEq(a.keys(rot), 1, "whole transaction reverted: no rotation");
        assertEq(a.keys(n1), 0);
    }

    function test_rotation_bundleOfTwoOpsNeedsChainedSignatures() public {
        address k1 = vm.addr(_pkOf(1));
        PackedUserOperation memory op1 = _rotOp(a, ROT_PK, k1, address(0xCAFE), 1, "");
        PackedUserOperation memory op2 = _op(address(a), _cd(n2, address(0xCAFE), 1, ""));
        op2.nonce = op1.nonce + 1;
        op2 = _signed(op2, _pkOf(1)); // signed by the key that op1 installs
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = op1;
        ops[1] = op2;
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);
        assertEq(a.keys(rot), 2);
        assertEq(a.keys(k1), 2);
        assertEq(a.keys(n2), 1);
    }

    // ============================================================ signature types (Safe convention)

    function test_signature_bothTypesAuthenticateTheSameOperation() public {
        for (uint8 kind = 0; kind < 2; ++kind) {
            LeanBunkerAccount b =
                LeanBunkerAccount(payable(factory.createAccount(_initKeys(), bytes32(uint256(300 + kind)))));
            PackedUserOperation memory op = _op(address(b), _cd(n1, address(0xCAFE), 1, ""));
            bytes32 h = ep.getUserOpHash(op);
            op = _signed(op, ROT_PK, kind);
            assertEq(ep.getUserOpHash(op), h, "signature is not part of the hash");
            uint8 v = uint8(op.signature[64]);
            assertEq(v, kind == PERSONAL ? (v == 31 || v == 32 ? v : 0) : (v == 27 || v == 28 ? v : 0));
            assertEq(_validate(b, op), 0, "valid");
            assertEq(b.keys(rot), 2);
            assertEq(b.keys(n1), 1);
        }
    }

    function test_signature_typedAndPersonalAreDifferentSignaturesNotInterchangeable() public {
        PackedUserOperation memory op = _op(address(a), _cd(n1, address(0xCAFE), 1, ""));
        bytes32 h = ep.getUserOpHash(op);
        // a v = 27/28 signature over the personal_sign digest, relabelled, must not authenticate (and vice versa)
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(ROT_PK, keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", h)));
        op.signature = abi.encodePacked(r, s, v); // typed label over a personal_sign signature
        assertEq(_validate(a, op), 1);
        (v, r, s) = vm.sign(ROT_PK, h);
        op.signature = abi.encodePacked(r, s, v + 4); // personal label over a typed signature
        assertEq(_validate(a, op), 1);
        _assertUntouched();
    }

    function test_signature_rejectsEveryUnsupportedVariant() public {
        PackedUserOperation memory op = _op(address(a), _cd(n1, address(0xCAFE), 1, ""));
        bytes32 h = ep.getUserOpHash(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ROT_PK, h);
        // every v except 27/28/31/32
        for (uint256 x; x < 256; ++x) {
            if (x == 27 || x == 28 || x == 31 || x == 32) continue;
            op.signature = abi.encodePacked(r, s, uint8(x));
            assertEq(_validate(a, op), 1, "unsupported v");
        }
        // high-s twin of a valid signature (malleability), in both types
        bytes32 hs = bytes32(0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141 - uint256(s));
        op.signature = abi.encodePacked(r, hs, v == 27 ? uint8(28) : uint8(27));
        assertEq(_validate(a, op), 1, "high-s typed");
        op.signature = abi.encodePacked(r, hs, v == 27 ? uint8(32) : uint8(31));
        assertEq(_validate(a, op), 1, "high-s personal");
        // wrong lengths: empty, 64, 66, 130 (ERC-2098 compact and Safe contract signatures are not supported)
        bytes memory good = abi.encodePacked(r, s, v);
        op.signature = "";
        assertEq(_validate(a, op), 1);
        op.signature = abi.encodePacked(r, s);
        assertEq(_validate(a, op), 1, "64 bytes (EIP-2098)");
        op.signature = abi.encodePacked(good, uint8(0));
        assertEq(_validate(a, op), 1, "66 bytes");
        op.signature = abi.encodePacked(good, good);
        assertEq(_validate(a, op), 1, "130 bytes");
        _assertUntouched();
        // the unmodified signature is accepted
        op.signature = good;
        assertEq(_validate(a, op), 0);
    }

    function test_signature_malformedNeverRevertsAndChangesNothing() public {
        PackedUserOperation memory op = _op(address(a), _cd(n1, address(0xCAFE), 1, ""));
        bytes[4] memory sigs = [bytes(""), hex"1234", new bytes(65), new bytes(97)];
        for (uint256 i; i < sigs.length; ++i) {
            op.signature = sigs[i];
            assertEq(_validate(a, op), 1);
        }
        _assertUntouched();
    }

    function test_signature_unauthorisedSigner() public {
        assertEq(_validate(a, _signed(_op(address(a), _cd(n1, address(0xCAFE), 1, "")), _pkOf(42))), 1);
        _assertUntouched();
    }

    // ============================================================ the standard hash binds the rotation parameters

    function test_hash_bindsNextCallsAndEveryGasField() public {
        PackedUserOperation memory op = _op(address(a), _cd(n1, address(0xCAFE), 1, ""));
        bytes memory sig = _sigOver(ROT_PK, ep.getUserOpHash(op), TYPED);
        // 1) other replacement signer, 2) other application call, 3) other value, 4) other gas field, 5) other nonce,
        // 6) a retireKeys call appended: each changes userOpHash, so the old signature recovers a stranger
        BaseAccount.Call[] memory withRetire = new BaseAccount.Call[](2);
        withRetire[0] = BaseAccount.Call(address(0xCAFE), 1, "");
        withRetire[1] = BaseAccount.Call(address(a), 0, abi.encodeCall(a.retireKeys, (_list1(n3))));
        bytes[6] memory changed = [
            _cd(n2, address(0xCAFE), 1, ""),
            _cd(n1, address(0xBAD), 1, ""),
            _cd(n1, address(0xCAFE), 2, ""),
            _cd(n1, address(0xCAFE), 1, ""),
            _cd(n1, address(0xCAFE), 1, ""),
            _cd(n1, withRetire)
        ];
        for (uint256 i; i < 6; ++i) {
            PackedUserOperation memory t = _op(address(a), changed[i]);
            t.signature = sig;
            if (i == 3) t.preVerificationGas += 1;
            if (i == 4) t.nonce += 1;
            assertEq(_validate(a, t), 1, "tampered after signing");
        }
        _assertUntouched();
        op.signature = sig;
        assertEq(_validate(a, op), 0, "untampered");
    }

    function test_hash_signatureBoundToAccountAndChain() public {
        LeanBunkerAccount other = LeanBunkerAccount(payable(factory.createAccount(_initKeys(), bytes32(uint256(99)))));
        PackedUserOperation memory op = _signed(_op(address(a), _cd(n1, address(0xCAFE), 1, "")), ROT_PK);
        op.sender = address(other); // same keys, other account (the hash includes the sender)
        assertEq(_validate(other, op), 1);
        op = _signed(_op(address(a), _cd(n1, address(0xCAFE), 1, "")), ROT_PK);
        vm.chainId(block.chainid + 1);
        assertEq(_validate(a, op), 1, "other chain");
        assertEq(a.keys(rot), 1);
    }

    // ============================================================ execution calldata: malformed, ambiguous, bypass attempts

    function _sign(PackedUserOperation memory op) internal view returns (PackedUserOperation memory) {
        return _signed(op, ROT_PK);
    }

    /// @dev validation of structurally malformed calldata reverts (it is not an authentication failure) and writes nothing
    function _assertMalformed(bytes memory callData, string memory what) internal {
        PackedUserOperation memory op = _sign(_op(address(a), callData));
        bytes32 h = ep.getUserOpHash(op);
        vm.prank(address(ep));
        vm.expectRevert(LeanBunkerAccount.MalformedOperation.selector);
        a.validateUserOp(op, h, 0);
        assertEq(a.keys(rot), 1, what);
        assertEq(a.keys(n1), 0, what);
    }

    /// @dev a dirty replacement word is rejected by the standard ABI decoder: a plain revert (no custom error, no return data), and nothing is written
    function _assertDirtyWordReverts(bytes memory callData, string memory what) internal {
        PackedUserOperation memory op = _sign(_op(address(a), callData));
        bytes32 h = ep.getUserOpHash(op);
        vm.prank(address(ep));
        vm.expectRevert(bytes(""));
        a.validateUserOp(op, h, 0);
        assertEq(a.keys(rot), 1, what);
        assertEq(a.keys(n1), 0, what);
    }

    function test_calldata_onlyTheRotatingEntryPointIsAcceptedByValidation() public {
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(address(0xCAFE), 1, "");
        // standard SimpleAccount/BaseAccount entry points, empty and short calldata, unknown selectors, ERC-1271
        // registration, retireKeys and upgrades called directly, a selector without arguments
        bytes[9] memory bad = [
            abi.encodeCall(BaseAccount.execute, (address(0xCAFE), 1, "")),
            abi.encodeCall(BaseAccount.executeBatch, (calls)),
            bytes(""),
            hex"deadbeef",
            abi.encodeCall(LeanBunkerAccount.addSignedHash, (bytes32(uint256(1)))),
            abi.encodeCall(LeanBunkerAccount.retireKeys, (_list1(rot))),
            abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(0xBEEF), ""),
            abi.encodePacked(LeanBunkerAccount.rotateAndExecute.selector), // selector only
            abi.encodePacked(LeanBunkerAccount.rotateAndExecute.selector, uint256(uint160(n1))) // one head word
        ];
        for (uint256 i; i < bad.length; ++i) {
            _assertMalformed(bad[i], "not a rotation");
        }
        _assertUntouched();
    }

    function test_calldata_inheritedExecutionEntryPointsCannotBeCalledByEntryPointOrKeys() public {
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(address(0xCAFE), 1, "");
        // as the EntryPoint (what a successful validation of that calldata would lead to), as a key, as anybody
        address[3] memory callers = [address(ep), rot, address(this)];
        for (uint256 i; i < 3; ++i) {
            vm.prank(callers[i]);
            vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.NotSelf.selector, callers[i]));
            a.execute(address(0xCAFE), 1, "");
            vm.prank(callers[i]);
            vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.NotSelf.selector, callers[i]));
            a.executeBatch(calls);
        }
        // rotateAndExecute itself is EntryPoint-only
        vm.expectRevert(
            abi.encodeWithSelector(BaseAccount.NotFromEntryPoint.selector, address(this), address(a), address(ep))
        );
        a.rotateAndExecute(n1, calls);
        vm.prank(rot);
        vm.expectRevert(abi.encodeWithSelector(BaseAccount.NotFromEntryPoint.selector, rot, address(a), address(ep)));
        a.rotateAndExecute(n1, calls);
    }

    function test_calldata_replacementWordMustBeACleanAddress() public {
        bytes memory good = _cd(n1, address(0xCAFE), 1, "");
        assertEq(_validate(a, _sign(_op(address(a), good))), 0, "sanity");
        a = _newAccountFresh(10);
        // every one of the 12 upper bytes of the `next` word is checked by the STANDARD ABI decoder (`abi.decode`, plain revert):
        // the decoder of `rotateAndExecute` would revert too, so validation never reads a different `next` than execution
        for (uint256 i; i < 12; ++i) {
            bytes memory dirty = bytes.concat(good);
            dirty[4 + i] = 0x01;
            _assertDirtyWordReverts(dirty, "dirty address word");
        }
        // an offset that is not canonical is not examined by validation (execution decodes the tail, see next test)
        _assertUntouched();
    }

    function _newAccountFresh(uint256 salt) internal returns (LeanBunkerAccount b) {
        b = LeanBunkerAccount(payable(factory.createAccount(_initKeys(), bytes32(salt))));
        ep.depositTo{value: 10 ether}(address(b));
        vm.deal(address(b), 1 ether);
        // keep helper state consistent: the tests above use `a`; callers reassign it
    }

    function test_calldata_malformedCallsTailMakesExecutionRevertAfterRotation() public {
        // validation reads `next` only; a truncated `calls` tail passes validation and fails in execution,
        // exactly like any application failure: the rotation persists.
        bytes memory good = _cd(n1, address(0xCAFE), 1, "");
        bytes memory truncated = new bytes(4 + 0x40 + 16); // `next`, the calls offset, then a truncated calls length word
        for (uint256 i; i < truncated.length; ++i) truncated[i] = good[i];
        vm.recordLogs();
        _handle(_signed(_op(address(a), truncated), ROT_PK));
        (bool ok,) = _lastSuccess();
        assertFalse(ok, "execution reverted");
        assertEq(a.keys(rot), 2, "rotation persisted");
        assertEq(a.keys(n1), 1);
    }

    function test_calldata_validationAndExecutionDecodeTheSameParameters() public {
        // executed batch and rotation come from ONE calldata: rotate to n1, send two payments
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](2);
        calls[0] = BaseAccount.Call(address(0xF001), 1, "");
        calls[1] = BaseAccount.Call(address(0xF002), 2, "");
        vm.recordLogs();
        _handle(_signed(_op(address(a), _cd(n1, calls)), EMG_PK));
        (bool ok,) = _lastSuccess();
        assertTrue(ok);
        assertEq(address(0xF001).balance, 1);
        assertEq(address(0xF002).balance, 2);
        assertEq(a.keys(emg), 2);
        assertEq(a.keys(n1), 1);
        assertEq(a.keys(rot), 1);
    }

    function test_calldata_selfCallsBatchesAndNestedExecutionStillWork() public {
        // an authenticated execution may call the account itself (upgrade, hash registration, nested batch)
        BaseAccount.Call[] memory inner = new BaseAccount.Call[](1);
        inner[0] = BaseAccount.Call(address(0xF003), 3, "");
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](3);
        calls[0] = BaseAccount.Call(address(a), 0, abi.encodeCall(LeanBunkerAccount.addSignedHash, (keccak256("m"))));
        calls[1] = BaseAccount.Call(address(a), 0, abi.encodeCall(BaseAccount.executeBatch, (inner)));
        calls[2] = BaseAccount.Call(address(a), 0, abi.encodeCall(BaseAccount.execute, (address(0xF004), 4, "")));
        vm.recordLogs();
        _handle(_signed(_op(address(a), _cd(n1, calls)), ROT_PK));
        (bool ok,) = _lastSuccess();
        assertTrue(ok);
        assertTrue(a.signed(keccak256("m")));
        assertEq(address(0xF003).balance, 3);
        assertEq(address(0xF004).balance, 4);
    }

    // ============================================================ failed authentication changes nothing

    function test_failedAuth_nextMustBeUnused() public {
        assertEq(_validate(a, _signed(_op(address(a), _cd(emg, address(0xCAFE), 1, "")), ROT_PK)), 1, "next is active");
        assertEq(
            _validate(a, _signed(_op(address(a), _cd(rot, address(0xCAFE), 1, "")), ROT_PK)), 1, "next is the signer"
        );
        assertEq(
            _validate(a, _signed(_op(address(a), _cd(address(0), address(0xCAFE), 1, "")), ROT_PK)), 1, "next is zero"
        );
        _rotate(a, ROT_PK, n1); // rot is now retired
        assertEq(
            _validate(a, _signed(_op(address(a), _cd(rot, address(0xCAFE), 1, "")), EMG_PK)),
            1,
            "next is retired: never again"
        );
        assertEq(a.keys(rot), 2);
    }

    function test_validateUserOp_onlyEntryPoint() public {
        PackedUserOperation memory op = _op(address(a), "");
        vm.expectRevert(
            abi.encodeWithSelector(BaseAccount.NotFromEntryPoint.selector, address(this), address(a), address(ep))
        );
        a.validateUserOp(op, bytes32(0), 0);
    }

    // ============================================================ retireKeys: execution-time account management

    /// @dev one authenticated operation by `pk`: rotate to `next`, then call `retireKeys(list)` (as a self-call) in the same batch
    function _retireOp(uint256 pk, address next, address[] memory list)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return _signed(
            _op(address(a), _cd(next, address(a), 0, abi.encodeCall(LeanBunkerAccount.retireKeys, (list)))), pk
        );
    }

    function _run(PackedUserOperation memory op) internal returns (bool ok) {
        vm.recordLogs();
        _handle(op);
        (ok,) = _lastSuccess();
    }

    function test_retire_neverUsedKeyBecomesRetired_0to2() public {
        assertTrue(_run(_retireOp(EMG_PK, n1, _list1(n2))));
        assertEq(a.keys(n2), 2, "state 0 -> 2");
        assertEq(a.keys(emg), 2, "signer retired by validation");
        assertEq(a.keys(n1), 1);
        assertEq(a.keys(rot), 1, "unrelated active key untouched");
    }

    function test_retire_activeOtherKey_1to2() public {
        assertTrue(_run(_retireOp(EMG_PK, n1, _list1(rot))));
        assertEq(a.keys(rot), 2);
    }

    function test_retire_idempotent_2to2_andEventsOnlyOnChange() public {
        _rotate(a, ROT_PK, n1); // rot -> 2
        vm.recordLogs();
        _handle(_retireOp(EMG_PK, n2, _list2(rot, n3)));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 retired;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == LeanBunkerAccount.KeyRetired.selector) {
                retired++;
                assertTrue(address(uint160(uint256(logs[i].topics[1]))) != rot, "no event for an already retired key");
            }
        }
        assertEq(retired, 2, "emergency signer (validation) and n3 (execution); rot was already retired");
        assertEq(a.keys(rot), 2);
        assertEq(a.keys(n3), 2);
        assertEq(a.keys(n2), 1);
    }

    function test_retire_theAuthenticatingSignerInTheListIsHarmless() public {
        assertTrue(_run(_retireOp(EMG_PK, n1, _list1(emg))));
        assertEq(a.keys(emg), 2);
        assertEq(a.keys(n1), 1);
    }

    function test_retire_retiredNeverComesBack() public {
        assertTrue(_run(_retireOp(EMG_PK, n1, _list1(n2))));
        assertEq(_validate(a, _signed(_op(address(a), _cd(n2, address(0xCAFE), 1, "")), ROT_PK)), 1, "as replacement");
        assertEq(a.keys(n2), 2);
    }

    function test_retire_emptyListAndLargeListsAreFine() public {
        assertTrue(_run(_retireOp(EMG_PK, n1, new address[](0))));
        address[] memory l = new address[](16);
        for (uint256 i; i < 16; ++i) l[i] = address(uint160(0x2000 + i));
        assertTrue(_run(_retireOp(ROT_PK, n2, l)));
        for (uint256 i; i < 16; ++i) assertEq(a.keys(l[i]), 2);
    }

    function test_retire_onlyThroughAuthenticatedSelfCall() public {
        address[] memory l = _list1(n2);
        // not callable by anybody, a key, or the EntryPoint directly
        address[3] memory callers = [address(this), rot, address(ep)];
        for (uint256 i; i < 3; ++i) {
            vm.prank(callers[i]);
            vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.NotSelf.selector, callers[i]));
            a.retireKeys(l);
        }
        assertEq(a.keys(n2), 0);
    }

    function test_retire_isRevertedWithTheExecutionButRotationPersists() public {
        // retireKeys followed by a failing call in the same atomic batch: the retirement is undone, the rotation is not
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](2);
        calls[0] = BaseAccount.Call(address(a), 0, abi.encodeCall(LeanBunkerAccount.retireKeys, (_list2(rot, n2))));
        calls[1] = BaseAccount.Call(address(new Reverter()), 0, abi.encodeCall(Reverter.boom, ()));
        assertFalse(_run(_signed(_op(address(a), _cd(n1, calls)), EMG_PK)), "execution reverted");
        assertEq(a.keys(emg), 2, "authenticating key still rotated");
        assertEq(a.keys(n1), 1);
        assertEq(a.keys(rot), 1, "additional retirement did not persist");
        assertEq(a.keys(n2), 0);
    }

    function test_retire_recoveryRetryWithTheReplacementSigner() public {
        // first attempt: the retirement execution fails -> the emergency key is rotated, nothing is retired
        uint256 newPk = _pkOf(7);
        address newKey = vm.addr(newPk);
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](2);
        calls[0] = BaseAccount.Call(address(a), 0, abi.encodeCall(LeanBunkerAccount.retireKeys, (_list1(rot))));
        calls[1] = BaseAccount.Call(address(new Reverter()), 0, abi.encodeCall(Reverter.boom, ()));
        assertFalse(_run(_signed(_op(address(a), _cd(newKey, calls)), EMG_PK)));
        assertEq(a.keys(rot), 1, "retirement did not happen");
        assertEq(a.keys(newKey), 1, "replacement signer is authorised");
        // retry as a dedicated operation signed by the replacement signer
        assertTrue(_run(_retireOp(newPk, n2, _list1(rot))));
        assertEq(a.keys(rot), 2, "requested retirement reached state 2");
        assertEq(a.keys(newKey), 2);
        assertEq(a.keys(n2), 1);
    }

    /// @notice Accepted limitation: ERC-4337 validates a whole bundle before executing any of it, so an execution-time
    ///         retirement does not stop another operation of the same bundle that has already passed validation.
    function test_retire_sameBundleOperationAlreadyValidatedStillExecutes() public {
        // op1 (signed by ROT) retires EMG at execution; op2 (signed by EMG, own nonce lane) was validated before that
        PackedUserOperation memory op1 = _retireOp(ROT_PK, n1, _list1(emg));
        PackedUserOperation memory op2 = _op(address(a), _cd(n2, address(0xF00D), 1, ""));
        op2.nonce = ep.getNonce(address(a), 1);
        op2 = _signed(op2, EMG_PK);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = op1;
        ops[1] = op2;
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);
        assertEq(address(0xF00D).balance, 1, "already validated: executed although its key was retired meanwhile");
        // afterwards the key is dead for every later operation
        PackedUserOperation memory late = _signed(_op(address(a), _cd(n3, address(0xF00D), 1, "")), EMG_PK);
        assertEq(_validate(a, late), 1);
    }

    // ============================================================ addKeys: execution-time account management (0 -> 1)

    function _addOp(uint256 pk, address next, address[] memory list)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return _signed(_op(address(a), _cd(next, address(a), 0, abi.encodeCall(LeanBunkerAccount.addKeys, (list)))), pk);
    }

    function _callAdd(address[] memory l) internal returns (bool ok) {
        vm.prank(address(a));
        (ok,) = address(a).call(abi.encodeCall(LeanBunkerAccount.addKeys, (l)));
    }

    function test_addKeys_authorisesUnusedKeys_0to1_withEvents() public {
        vm.recordLogs();
        _handle(_addOp(EMG_PK, n1, _list2(n2, n3)));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 authorised;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == LeanBunkerAccount.KeyAuthorized.selector) authorised++;
        }
        assertEq(authorised, 3, "replacement (validation) + two added keys (execution)");
        assertEq(a.keys(n1), 1);
        assertEq(a.keys(n2), 1);
        assertEq(a.keys(n3), 1);
        assertEq(a.keys(emg), 2, "authenticating key still rotated");
        assertEq(a.keys(rot), 1);
    }

    function test_addKeys_zeroAddressRevertsWholeCall() public {
        address[] memory l = _list2(n2, address(0));
        vm.prank(address(a));
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.InvalidKey.selector, address(0)));
        a.addKeys(l);
        assertEq(a.keys(n2), 0, "no partial effect");
    }

    function test_addKeys_activeAndRetiredKeysAreRejected_state2IsNeverLeft() public {
        vm.prank(address(a));
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.InvalidKey.selector, rot));
        a.addKeys(_list1(rot)); // active
        vm.prank(address(a));
        a.retireKeys(_list1(n2)); // 0 -> 2
        vm.prank(address(a));
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.InvalidKey.selector, n2));
        a.addKeys(_list1(n2)); // retired, never-used
        _rotate(a, ROT_PK, n1); // rot -> 2 by validation
        vm.prank(address(a));
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.InvalidKey.selector, rot));
        a.addKeys(_list1(rot)); // retired after use
        // duplicates inside one list: the second occurrence is already active
        vm.prank(address(a));
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.InvalidKey.selector, n3));
        a.addKeys(_list2(n3, n3));
        assertEq(a.keys(n2), 2);
        assertEq(a.keys(rot), 2);
        assertEq(a.keys(n3), 0);
    }

    function test_addKeys_onlyThroughAuthenticatedSelfCall() public {
        address[3] memory callers = [address(this), rot, address(ep)];
        for (uint256 i; i < 3; ++i) {
            vm.prank(callers[i]);
            vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.NotSelf.selector, callers[i]));
            a.addKeys(_list1(n2));
        }
        assertEq(a.keys(n2), 0);
        assertTrue(_callAdd(_list1(n2)), "the account itself may");
    }

    function test_addKeys_emptyAndLargeListsAreFine() public {
        assertTrue(_run(_addOp(EMG_PK, n1, new address[](0))));
        address[] memory l = new address[](16);
        for (uint256 i; i < 16; ++i) l[i] = address(uint160(0x3000 + i));
        assertTrue(_run(_addOp(ROT_PK, n2, l)));
        for (uint256 i; i < 16; ++i) assertEq(a.keys(l[i]), 1);
    }

    function test_addKeys_isRevertedWithTheExecutionButRotationPersists() public {
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](2);
        calls[0] = BaseAccount.Call(address(a), 0, abi.encodeCall(LeanBunkerAccount.addKeys, (_list1(n2))));
        calls[1] = BaseAccount.Call(address(new Reverter()), 0, abi.encodeCall(Reverter.boom, ()));
        assertFalse(_run(_signed(_op(address(a), _cd(n1, calls)), EMG_PK)), "execution reverted");
        assertEq(a.keys(emg), 2, "mandatory rotation persisted");
        assertEq(a.keys(n1), 1);
        assertEq(a.keys(n2), 0, "added key did not persist");
    }

    function test_addKeys_independentOperationsWithDifferentKeysAndNonceLanes() public {
        // ROT authorises k_b on lane 0; afterwards ROT's replacement (n1) and k_b are active simultaneously
        uint256 pkB = _pkOf(8);
        uint256 pkA = _pkOf(9);
        address kb = vm.addr(pkB);
        address ka = vm.addr(pkA);
        assertTrue(_run(_addOp(ROT_PK, ka, _list1(kb))));
        assertEq(a.keys(ka), 1);
        assertEq(a.keys(kb), 1);
        // two operations in one bundle, different keys, different lanes; neither depends on the other's execution
        PackedUserOperation memory opA = _op(address(a), _cd(n2, address(0xAAA1), 1, ""));
        opA.nonce = ep.getNonce(address(a), 0);
        PackedUserOperation memory opB = _op(address(a), _cd(n3, address(0xBBB1), 1, ""));
        opB.nonce = ep.getNonce(address(a), 1);
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        ops[0] = _signed(opA, pkA);
        ops[1] = _signed(opB, pkB);
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);
        assertEq(address(0xAAA1).balance, 1);
        assertEq(address(0xBBB1).balance, 1);
        assertEq(a.keys(ka), 2);
        assertEq(a.keys(kb), 2);
        assertEq(a.keys(n2), 1);
        assertEq(a.keys(n3), 1);
    }

    // ============================================================ ERC-1271, upgrades, ordinary use

    function test_1271_unregisteredIsInvalidAndSignatureIgnored() public view {
        assertEq(a.isValidSignature(keccak256("m"), ""), bytes4(0xffffffff));
        assertEq(a.isValidSignature(keccak256("m"), hex"deadbeef"), bytes4(0xffffffff));
    }

    function test_1271_validEcdsaSignatureByActiveKeyDoesNotValidate() public view {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ROT_PK, keccak256("m"));
        assertEq(a.isValidSignature(keccak256("m"), abi.encodePacked(r, s, v)), bytes4(0xffffffff));
    }

    function testFuzz_1271_signatureArgumentIsIgnored(bytes32 h, bytes calldata sig) public view {
        assertEq(a.isValidSignature(h, sig), bytes4(0xffffffff));
    }

    function test_1271_registrationThroughAuthenticatedExecutionOnly() public {
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.NotSelf.selector, address(this)));
        a.addSignedHash(keccak256("m"));
        vm.prank(rot);
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.NotSelf.selector, rot));
        a.addSignedHash(keccak256("m"));
        _handle(_rotOp(a, ROT_PK, n1, address(a), 0, abi.encodeCall(LeanBunkerAccount.addSignedHash, (keccak256("m")))));
        assertEq(a.isValidSignature(keccak256("m"), ""), bytes4(0x1626ba7e));
        assertEq(a.isValidSignature(keccak256("other"), ""), bytes4(0xffffffff));
    }

    function test_upgrade_directCallsRevert() public {
        TestAccountV2 v2 = new TestAccountV2(IEntryPoint(address(ep)));
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.NotSelf.selector, address(this)));
        a.upgradeToAndCall(address(v2), "");
        vm.prank(rot);
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerAccount.NotSelf.selector, rot));
        a.upgradeToAndCall(address(v2), "");
    }

    function test_upgrade_throughBunkerAuthenticationKeepsKeyAndHashState() public {
        _handle(_rotOp(a, ROT_PK, n1, address(a), 0, abi.encodeCall(LeanBunkerAccount.addSignedHash, (keccak256("m")))));
        TestAccountV2 v2 = new TestAccountV2(IEntryPoint(address(ep)));
        _handle(
            _signed(
                _op(
                    address(a),
                    _cd(n2, address(a), 0, abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(v2), ""))
                ),
                EMG_PK
            )
        );
        TestAccountV2 up = TestAccountV2(payable(address(a)));
        assertEq(up.version(), 2);
        assertEq(up.keys(rot), 2);
        assertEq(up.keys(n1), 1);
        assertEq(up.keys(emg), 2, "the emergency key authorised the upgrade and was rotated");
        assertEq(up.keys(n2), 1);
        assertTrue(up.signed(keccak256("m")));
    }

    function test_upgrade_toNonUupsTargetFailsAndKeepsAccountUsable() public {
        bytes memory up = abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(new NotAnAccount()), "");
        vm.recordLogs();
        _handle(_signed(_op(address(a), _cd(n1, address(a), 0, up)), ROT_PK));
        (bool ok,) = _lastSuccess();
        assertFalse(ok, "upgrade reverted");
        assertEq(a.keys(n1), 1, "rotation persisted");
        PackedUserOperation memory bad = _rotOp(a, _pkOf(0), n2, address(0xCAFE), 1, ""); // not an authorised key
        _failedOp("AA24 signature error");
        _handle(bad);
    }

    function test_erc20TransferStillWorks() public {
        TestToken t = new TestToken();
        t.transfer(address(a), 100 ether);
        _handle(_rotOp(a, ROT_PK, n1, address(t), 0, abi.encodeCall(t.transfer, (address(0xCAFE), 5 ether))));
        assertEq(t.balanceOf(address(0xCAFE)), 5 ether);
    }

    function test_tokenCallbacksAreAccepted() public view {
        assertTrue(a.supportsInterface(0x150b7a02)); // IERC721Receiver
        assertTrue(a.supportsInterface(0x4e2312e0)); // IERC1155Receiver
    }
}
