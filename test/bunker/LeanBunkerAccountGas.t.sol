// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {SimpleAccount} from "account-abstraction/accounts/SimpleAccount.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {BunkerSetup} from "../utils/BunkerSetup.sol";
import {LeanBunkerAccount} from "../../src/LeanBunkerAccount.sol";
import {LeanBunkerAccountFactory} from "../../src/LeanBunkerAccountFactory.sol";

contract GasCounter {
    uint256 public count;

    function increment() external payable {
        count++;
    }
}

/// Full-account gas measurements through the REAL EntryPoint v0.9.0 `handleOps` (informational: they only assert sanity bounds;
/// the numbers are in the README). RUN WITH `forge test --isolate --match-contract LeanBunkerAccountGasTest -vv`
/// (`--isolate`: every top-level call is a separate transaction, so storage pricing is realistic; without it a whole test is ONE
/// transaction and storage writes are drastically under-priced). Baseline = the UNMODIFIED account-abstraction v0.9.0 SimpleAccount.
contract LeanBunkerAccountGasTest is BunkerSetup {
    function _gasHandle(PackedUserOperation memory op) internal returns (uint256 used) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        ep.handleOps(ops, beneficiary);
        used = vm.lastCallGas().gasTotalUsed; // meaningful only with isolate = true
    }

    function _gasValidate(LeanBunkerAccount a, PackedUserOperation memory op)
        internal
        returns (uint256 used, uint256 vd)
    {
        bytes32 h = ep.getUserOpHash(op);
        vm.prank(address(ep));
        vd = a.validateUserOp(op, h, 0);
        used = vm.lastCallGas().gasTotalUsed;
    }

    function _fresh(uint256 salt) internal returns (LeanBunkerAccount a) {
        a = LeanBunkerAccount(payable(factory.createAccount(_initKeys(), bytes32(salt))));
        ep.depositTo{value: 10 ether}(address(a));
        vm.deal(address(a), 1 ether);
    }

    function _calldataLen(PackedUserOperation memory op) internal view returns (uint256) {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        return abi.encodeCall(ep.handleOps, (ops, beneficiary)).length;
    }

    function test_gas_handleOps() public {
        vm.deal(address(0xCAFE), 1 wei); // the call target and the bundler beneficiary exist before every op: no op pays the 25k
        vm.deal(beneficiary, 1 wei); // new-account surcharge, so all measurements are comparable
        // baseline: the unmodified SimpleAccount, same ETH transfer
        SimpleAccount base = SimpleAccount(
            payable(address(
                    new ERC1967Proxy(address(new SimpleAccount(ep)), abi.encodeCall(SimpleAccount.initialize, (rot)))
                ))
        );
        ep.depositTo{value: 10 ether}(address(base));
        PackedUserOperation memory bop =
            _op(address(base), abi.encodeCall(BaseAccount.execute, (address(0xCAFE), 1, "")));
        bop = _signed(bop, ROT_PK);
        uint256 cdBase = _calldataLen(bop);
        uint256 gBase = _gasHandle(bop);
        PackedUserOperation memory bop2 =
            _signed(_op(address(base), abi.encodeCall(BaseAccount.execute, (address(0xCAFE), 1, ""))), ROT_PK);
        uint256 gBase2 = _gasHandle(bop2);

        LeanBunkerAccount a = _fresh(1);
        PackedUserOperation memory rop = _rotOp(a, ROT_PK, address(0x1001), address(0xCAFE), 1, "");
        uint256 cdRot = _calldataLen(rop);
        uint256 gRot = _gasHandle(rop);
        PackedUserOperation memory rop2 =
            _signed(_op(address(a), _cd(address(0x1002), address(0xCAFE), 1, "")), EMG_PK, PERSONAL);
        uint256 gRot2 = _gasHandle(rop2);
        // recovery: one dedicated operation whose execution retires k never-used addresses (execution gas, not validation gas)
        uint256[5] memory ks = [uint256(1), 2, 4, 8, 16];
        uint256[5] memory gRec;
        uint256 cdRec4;
        for (uint256 j; j < 5; ++j) {
            address[] memory rk = new address[](ks[j]);
            for (uint256 i; i < ks[j]; ++i) rk[i] = address(uint160(0x3000 + i));
            LeanBunkerAccount ar = _fresh(20 + j);
            PackedUserOperation memory pr =
                _signed(_op(address(ar), _retireCd(address(ar), address(0x1003), rk)), EMG_PK);
            if (ks[j] == 4) cdRec4 = _calldataLen(pr);
            gRec[j] = _gasHandle(pr);
        }

        emit log_named_uint("handleOps, unmodified SimpleAccount (baseline), 1st op", gBase);
        emit log_named_uint("handleOps, unmodified SimpleAccount, 2nd op", gBase2);
        emit log_named_uint("handleOps, bunker normal rotation, typed signature (1st)", gRot);
        emit log_named_uint("handleOps, bunker normal rotation, personal_sign signature (2nd, same account)", gRot2);
        for (uint256 j; j < 5; ++j) {
            emit log_named_uint(
                string.concat(
                    "handleOps, bunker recovery (retireKeys during execution), ", vm.toString(ks[j]), " never-used keys"
                ),
                gRec[j]
            );
        }
        emit log_named_uint("overhead of normal rotation vs SimpleAccount (1st op)", gRot - gBase);
        emit log_named_uint("overhead of normal rotation vs SimpleAccount (2nd op)", gRot2 - gBase2);
        emit log_named_uint("overhead of 4-key recovery vs SimpleAccount (1st op)", gRec[2] - gBase);
        emit log_named_uint("handleOps calldata bytes, SimpleAccount", cdBase);
        emit log_named_uint("handleOps calldata bytes, bunker rotation", cdRot);
        emit log_named_uint("handleOps calldata bytes, bunker recovery retiring 4 keys", cdRec4);
        assertGt(gRot, gBase);
        assertLt(gRec[2], 400_000);
    }

    function test_gas_validationOnly() public {
        LeanBunkerAccount a = _fresh(4);
        PackedUserOperation memory op = _signed(_op(address(a), _cd(address(0x1001), address(0xCAFE), 1, "")), ROT_PK);
        (uint256 gOk, uint256 vd) = _gasValidate(a, op);
        assertEq(vd, 0);
        // valid but by an unauthorised key (what a bundler's gas estimation with a dummy signature sees): the failure path stops
        // before the storage writes, so such an estimate undercounts the real validation gas.
        LeanBunkerAccount b = _fresh(5);
        PackedUserOperation memory bad =
            _signed(_op(address(b), _cd(address(0x1001), address(0xCAFE), 1, "")), _pkOf(9));
        (uint256 gFail, uint256 vd2) = _gasValidate(b, bad);
        assertEq(vd2, 1);
        LeanBunkerAccount d = _fresh(7);
        PackedUserOperation memory pers =
            _signed(_op(address(d), _cd(address(0x1001), address(0xCAFE), 1, "")), ROT_PK, PERSONAL);
        (uint256 gPers,) = _gasValidate(d, pers);
        LeanBunkerAccount e = _fresh(8);
        PackedUserOperation memory empty = _op(address(e), _cd(address(0x1001), address(0xCAFE), 1, ""));
        (uint256 gEmpty,) = _gasValidate(e, empty);
        emit log_named_uint("validateUserOp, successful rotation, typed (state writes included)", gOk);
        emit log_named_uint("validateUserOp, successful rotation, personal_sign", gPers);
        emit log_named_uint("validateUserOp, well-formed but unauthorised signature (no writes)", gFail);
        emit log_named_uint("validateUserOp, empty signature", gEmpty);
        assertGt(gOk, gFail);
    }

    function test_gas_firstOpDeploysAccount() public {
        vm.deal(address(0xCAFE), 1 wei);
        vm.deal(beneficiary, 1 wei);
        bytes32 salt = bytes32(uint256(55));
        address predicted = factory.getAddress(_initKeys(), salt);
        ep.depositTo{value: 1 ether}(predicted);
        vm.deal(predicted, 1 ether);
        PackedUserOperation memory op = _op(predicted, _cd(address(0x1001), address(0xCAFE), 1, ""));
        op.initCode = abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (_initKeys(), salt)));
        uint256 g = _gasHandle(_signed(op, ROT_PK));
        emit log_named_uint("handleOps, first op deploys the account (initCode) + rotation", g);
    }

    /// deployment gas of the implementation and the factory (regular schedule)
    function test_gas_deployment() public {
        uint256 g0 = gasleft();
        LeanBunkerAccount i = _newImpl();
        uint256 gImpl = g0 - gasleft();
        emit log_named_uint("deployment gas, account implementation (init code executed + code deposit)", gImpl);
        emit log_named_uint("runtime code bytes", address(i).code.length);
    }

    // ------------------------------------------------------------------ as test/LeanAccount.t.sol measures

    /// The gas of the last call (a handleOps of the one operation `op`, a transaction of its own under `--isolate`: the
    /// 21,000, the calldata, every first access), and the bytes of its calldata and what they cost: the definitions of
    /// `_logGas` in test/utils/Setup.sol, which measures LeanAccount.
    function _logGas(string memory what, PackedUserOperation memory op) internal {
        uint256 gas = vm.lastCallGas().gasTotalUsed;
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        bytes memory data = abi.encodeCall(ep.handleOps, (ops, beneficiary));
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

    /// The operation of test/LeanAccount.t.sol: the account holds 10 ether, and the gas limits and the fees are those of
    /// `_op` of test/utils/Setup.sol.
    function _lean(address sender, bytes memory initCode, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(sender, callData);
        op.initCode = initCode;
        op.accountGasLimits = bytes32((uint256(1_500_000) << 128) | 1_000_000);
        op.preVerificationGas = 150_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
    }

    function _leanAccount(uint256 salt) internal returns (LeanBunkerAccount a) {
        a = LeanBunkerAccount(payable(factory.createAccount(_initKeys(), bytes32(salt))));
        vm.deal(address(a), 10 ether);
        ep.depositTo{value: 1 ether}(address(a));
    }

    function _sendAndLog(string memory what, PackedUserOperation memory op, uint256 pk) internal {
        op.signature = _sigOver(pk, ep.getUserOpHash(op), TYPED);
        _handle(op);
        _logGas(what, op);
    }

    function _theCall(address account, address target, uint256 value, bytes memory data)
        internal
        view
        returns (PackedUserOperation memory)
    {
        return _lean(account, "", _cd(vm.addr(_pkOf(50)), target, value, data));
    }

    function test_gas_oneCall() public {
        GasCounter counter = new GasCounter();
        LeanBunkerAccount a = _leanAccount(100);
        _sendAndLog(
            "handleOps, one call from a Bunker account",
            _theCall(address(a), address(counter), 0, abi.encodeCall(GasCounter.increment, ())),
            ROT_PK
        );
        assertEq(counter.count(), 1);
    }

    function test_gas_onePaymentToANewAddress() public {
        LeanBunkerAccount a = _leanAccount(101);
        address payable to = payable(makeAddr("recipient"));
        _sendAndLog("handleOps, one payment from a Bunker account", _theCall(address(a), to, 1 ether, ""), ROT_PK);
        assertEq(to.balance, 1 ether);
    }

    function test_gas_theAccountMadeByInitCodeAndOnePayment() public {
        address[] memory keys = _initKeys();
        address sender = factory.getAddress(keys, bytes32(uint256(102)));
        vm.deal(sender, 10 ether);
        address payable to = payable(makeAddr("recipient"));
        PackedUserOperation memory op = _lean(
            sender,
            abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (keys, bytes32(uint256(102))))),
            _cd(address(0x1001), to, 1 ether, "")
        );
        _sendAndLog("handleOps, a Bunker account deployed and one payment", op, ROT_PK);
        assertEq(to.balance, 1 ether);
    }

    /// The rotation alone: `rotateAndExecute(next, [])`.
    function test_gas_rotationOnly() public {
        LeanBunkerAccount a = _leanAccount(103);
        _sendAndLog(
            "handleOps, a rotation alone",
            _lean(address(a), "", _cd(address(0x1001), new BaseAccount.Call[](0))),
            ROT_PK
        );
        assertEq(a.keys(address(0x1001)), 1);
    }

    /// Each on an account of its own, as its first operation (like the others above: the nonce of the account at the
    /// EntryPoint is new).
    function test_gas_authorityManagement() public {
        LeanBunkerAccount a = _leanAccount(104);
        _sendAndLog(
            "handleOps, a rotation and addKeys of one key",
            _lean(
                address(a),
                "",
                _cd(
                    vm.addr(_pkOf(1)),
                    address(a),
                    0,
                    abi.encodeCall(LeanBunkerAccount.addKeys, (_list1(address(0x2001))))
                )
            ),
            ROT_PK
        );
        assertEq(a.keys(address(0x2001)), 1);

        a = _leanAccount(105);
        _sendAndLog(
            "handleOps, a rotation and retireKeys of one key that was never used",
            _lean(
                address(a),
                "",
                _cd(
                    vm.addr(_pkOf(1)),
                    address(a),
                    0,
                    abi.encodeCall(LeanBunkerAccount.retireKeys, (_list1(address(0x3001))))
                )
            ),
            ROT_PK
        );
        assertEq(a.keys(address(0x3001)), 2);

        a = _leanAccount(106);
        _sendAndLog(
            "handleOps, a rotation and addSignedHash (ERC-1271)",
            _lean(
                address(a),
                "",
                _cd(
                    vm.addr(_pkOf(1)),
                    address(a),
                    0,
                    abi.encodeCall(LeanBunkerAccount.addSignedHash, (keccak256("hash")))
                )
            ),
            ROT_PK
        );
        assertTrue(a.signed(keccak256("hash")));
    }

    /// The deployment of the factory, as that of the implementation (`test_gas_deployment`), in the gas of the transaction's
    /// execution (not the 21,000 or the calldata of a deployment transaction).
    function test_gas_factoryDeployment() public {
        uint256 g0 = gasleft();
        LeanBunkerAccountFactory f = new LeanBunkerAccountFactory(address(impl));
        uint256 gas = g0 - gasleft();
        emit log_named_uint("deployment gas, factory (init code executed + code deposit)", gas);
        emit log_named_uint("runtime code bytes, factory", address(f).code.length);
    }
}
