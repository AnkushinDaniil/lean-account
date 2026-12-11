// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {LeanBunkerAccountFactory} from "../../src/LeanBunkerAccountFactory.sol";
import {LeanBunkerAccount} from "../../src/LeanBunkerAccount.sol";

/// @dev Real EntryPoint v0.9.0 + the real LeanBunkerAccount behind the real factory/proxy.
///      Signatures are produced with the Foundry cheatcode over the REAL `EntryPoint.getUserOpHash` (standard EIP-712 hash),
///      in both supported types; nothing here reuses production signing code.
abstract contract BunkerSetup is Test {
    EntryPoint internal ep;
    LeanBunkerAccount internal impl;
    LeanBunkerAccountFactory internal factory;

    uint256 internal constant ROT_PK = 0xA11CE; // "normal rotating signer"
    uint256 internal constant EMG_PK = 0xE3E7; // "emergency signer" (a usage convention only)
    address internal rot;
    address internal emg;
    address payable internal beneficiary = payable(address(0xBEEF));
    address internal bundler = address(0xB00D1E); // v0.9: handleOps only from a plain EOA
    bytes32 internal constant SALT = bytes32(uint256(7));

    /// signature types (Safe convention)
    uint8 internal constant TYPED = 0; // v = 27/28: ECDSA over the EIP-712 userOpHash itself
    uint8 internal constant PERSONAL = 1; // v = 31/32: ECDSA over the EIP-191 personal_sign wrapping of the 32-byte userOpHash

    function setUp() public virtual {
        ep = new EntryPoint();
        impl = _newImpl();
        factory = new LeanBunkerAccountFactory(address(impl));
        rot = vm.addr(ROT_PK);
        emg = vm.addr(EMG_PK);
    }

    /// @dev the implementation under test
    function _newImpl() internal virtual returns (LeanBunkerAccount) {
        return new LeanBunkerAccount(IEntryPoint(address(ep)));
    }

    // ------------------------------------------------------------------ accounts and keys

    function _initKeys() internal view returns (address[] memory k) {
        k = new address[](2);
        k[0] = rot;
        k[1] = emg;
    }

    function _newAccount() internal returns (LeanBunkerAccount a) {
        a = LeanBunkerAccount(payable(factory.createAccount(_initKeys(), SALT)));
        ep.depositTo{value: 10 ether}(address(a));
        vm.deal(address(a), 1 ether);
    }

    function _pkOf(uint256 i) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode("bunker-test-key", i))) % (2 ** 255) + 1;
    }

    function _none() internal pure returns (address[] memory) {
        return new address[](0);
    }

    function _list1(address a) internal pure returns (address[] memory l) {
        l = new address[](1);
        l[0] = a;
    }

    function _list2(address a, address b) internal pure returns (address[] memory l) {
        l = new address[](2);
        l[0] = a;
        l[1] = b;
    }

    // ------------------------------------------------------------------ calldata of an operation

    function _one(address target, uint256 value, bytes memory data)
        internal
        pure
        returns (BaseAccount.Call[] memory c)
    {
        c = new BaseAccount.Call[](1);
        c[0] = BaseAccount.Call(target, value, data);
    }

    /// @dev `rotateAndExecute(next, calls)`: the only valid execution calldata
    function _cd(address next, BaseAccount.Call[] memory calls) internal pure returns (bytes memory) {
        return abi.encodeCall(LeanBunkerAccount.rotateAndExecute, (next, calls));
    }

    function _cd(address next, address target, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        return _cd(next, _one(target, value, data));
    }

    /// @dev recovery calldata: rotate to `next` and call the account's own `retireKeys(list)` in the same execution
    function _retireCd(address acct, address next, address[] memory list) internal pure returns (bytes memory) {
        return _cd(next, acct, 0, abi.encodeCall(LeanBunkerAccount.retireKeys, (list)));
    }

    // ------------------------------------------------------------------ user operations and signatures

    function _op(address sender, bytes memory callData) internal view returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = ep.getNonce(sender, 0);
        op.callData = callData;
        op.accountGasLimits = bytes32(abi.encodePacked(uint128(1_000_000), uint128(1_000_000))); // verification, call
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32(abi.encodePacked(uint128(1 gwei), uint128(1 gwei)));
    }

    function _sigOver(uint256 pk, bytes32 hash, uint8 kind) internal pure returns (bytes memory) {
        bytes32 d = kind == PERSONAL ? keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", hash)) : hash;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, d);
        require(
            uint256(s) <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0,
            "test signer produced high s"
        );
        return abi.encodePacked(r, s, kind == PERSONAL ? v + 4 : v);
    }

    function _signed(PackedUserOperation memory op, uint256 pk, uint8 kind)
        internal
        view
        returns (PackedUserOperation memory)
    {
        op.signature = _sigOver(pk, ep.getUserOpHash(op), kind);
        return op;
    }

    function _signed(PackedUserOperation memory op, uint256 pk) internal view returns (PackedUserOperation memory) {
        return _signed(op, pk, TYPED);
    }

    /// @dev a complete signed operation: `pk` rotates to `next` while calling `target`
    function _rotOp(LeanBunkerAccount a, uint256 pk, address next, address target, uint256 value, bytes memory data)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return _signed(_op(address(a), _cd(next, target, value, data)), pk);
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);
    }

    /// @dev rotate with `pk` to `next` while sending 1 wei to 0xCAFE
    function _rotate(LeanBunkerAccount a, uint256 pk, address next) internal {
        _handle(_rotOp(a, pk, next, address(0xCAFE), 1, ""));
    }

    /// @dev run the account's validation directly as the EntryPoint would (returns validationData; state changes persist)
    function _validate(LeanBunkerAccount a, PackedUserOperation memory op) internal returns (uint256 vd) {
        bytes32 h = ep.getUserOpHash(op); // evaluated before the prank (a prank covers exactly one call)
        vm.prank(address(ep));
        vd = a.validateUserOp(op, h, 0);
    }

    function _lastSuccess() internal view returns (bool ok, bytes memory revertReason) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            if (
                logs[i].topics[0]
                    == keccak256("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
            ) {
                (, ok,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            }
            if (logs[i].topics[0] == keccak256("UserOperationRevertReason(bytes32,address,uint256,bytes)")) {
                (, revertReason) = abi.decode(logs[i].data, (uint256, bytes));
            }
        }
    }
}
