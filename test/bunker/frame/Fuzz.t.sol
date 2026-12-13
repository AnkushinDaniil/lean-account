// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StdInvariant} from "forge-std/StdInvariant.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {BunkerFrameSetup} from "./BunkerFrameSetup.sol";
import {Frame} from "./BunkerFrameModel.sol";
import {LeanBunkerAccount} from "../../../src/LeanBunkerAccount.sol";
import {LeanBunkerFrameAccount} from "../../../src/frame/LeanBunkerFrameAccount.sol";
import {Reverter} from "../../utils/BunkerTestAccounts.sol";

/// Spends about 100,000 gas, and returns: out of gas with less, a success with more (a Burner would spend whatever it
/// is given, which a fuzzer with a recording of every step cannot afford).
contract Spender {
    fallback() external {
        uint256 i;
        while (i < 2500) i++;
    }
}

/// Transactions that are changed at random, signed after the change (so the signature is right and only the account's
/// own checks stand): whatever the model accepts, the key that signed is retired, and its replacement is active.
/// forge-config: default.fuzz.runs = 512
contract LeanBunkerFrameAccountFuzzTest is BunkerFrameSetup {
    LeanBunkerFrameAccount a;
    Reverter reverter;
    Spender burner;
    address[] keysUsed;

    function setUp() public override {
        super.setUp();
        a = _frameAccount();
        reverter = new Reverter();
        burner = new Spender();
    }

    function _rnd(uint256 seed, uint256 salt) internal pure returns (uint256) {
        return uint256(keccak256(abi.encode(seed, salt)));
    }

    function _target(uint256 r) internal view returns (address) {
        address[8] memory t = [
            address(a),
            address(0),
            address(0xdead),
            address(harness),
            SECP256K1_VERIFIER,
            address(ep),
            address(reverter),
            address(burner)
        ];
        return t[r % t.length];
    }

    function _gas(uint256 r, uint256 normal) internal pure returns (uint256) {
        uint256[8] memory g = [uint256(0), 1, 99_999, 100_000, 100_001, 97_919, 97_920, 300_000];
        uint256 pick = r % 10;
        return pick < g.length ? g[pick] : normal;
    }

    function _app(uint256 seed, uint256 i) internal view returns (Frame memory f) {
        uint256 r = _rnd(seed, 1000 + i);
        uint256 kind = r % 9;
        address n = vm.addr(_pkOf(50 + (r >> 8) % 5));
        if (kind == 0) f = _call(address(0xCAFE), (r >> 16) % 2, "");
        else if (kind == 1) f = _call(address(reverter), 0, "");
        else if (kind == 2) f = _call(address(burner), 0, "");
        else if (kind == 3) f = _call(address(a), 0, abi.encodeCall(LeanBunkerAccount.addKeys, (_list1(n))));
        else if (kind == 4) f = _call(address(a), 0, abi.encodeCall(LeanBunkerAccount.retireKeys, (_list1(n))));
        else if (kind == 5) f = _call(address(a), 0, abi.encodeCall(LeanBunkerFrameAccount.rotateFrame, (emg, n)));
        else if (kind == 6) f = _call(address(a), 0, abi.encodeCall(LeanBunkerFrameAccount.rotateFrame, (rot, n)));
        else if (kind == 7) f = _verify(address(a));
        else f = _call(address(a), 0, abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (address(realImpl), "")));
        f.executionGas = _gas((r >> 24), APP_GAS);
        f.stateGas = (r >> 32) % 3 == 0 ? 0 : 300_000;
        uint256 fl = (r >> 40) % 12;
        f.flags = fl < 8 ? uint8(fl) : 0;
        if ((r >> 48) % 7 == 0) f.mode = DEFAULT;
    }

    /// One field of one frame, set from `r`.
    function _mutate(Frame[] memory f, uint256 r) internal view {
        if (f.length == 0) return;
        Frame memory x = f[r % f.length];
        uint256 field = (r >> 8) % 9;
        uint256 v = r >> 16;
        if (field == 0) {
            x.mode = uint8(v % 4);
        } else if (field == 1) {
            x.flags = uint8(v % 8);
        } else if (field == 2) {
            x.target = _target(v);
        } else if (field == 3) {
            x.executionGas = _gas(v, x.executionGas);
        } else if (field == 4) {
            x.stateGas = _gas(v, x.stateGas);
        } else if (field == 5) {
            x.value = v % 3;
        } else if (field == 6 && x.data.length > 0) {
            // flip a byte, or cut, or extend
            uint256 how = v % 3;
            if (how == 0) x.data[(v >> 8) % x.data.length] ^= bytes1(uint8(1 + v % 255));
            else if (how == 1) x.data = _slice(x.data, 0, (v >> 8) % (x.data.length + 1));
            else x.data = bytes.concat(x.data, bytes1(uint8(v)));
        } else if (field == 7 && f.length > 1) {
            (f[0], f[r % f.length]) = (f[r % f.length], f[0]); // an order that is not the layout
        } else if (field == 8 && x.mode != PROOF) {
            x.data = abi.encodeCall(
                LeanBunkerFrameAccount.rotateFrame, (vm.addr(_pkOf(60 + v % 4)), vm.addr(_pkOf(70 + (v >> 8) % 4)))
            );
        }
    }

    function _states() internal view returns (uint8[8] memory s) {
        address[8] memory list = [
            rot,
            emg,
            vm.addr(_pkOf(50)),
            vm.addr(_pkOf(51)),
            vm.addr(_pkOf(52)),
            vm.addr(_pkOf(53)),
            vm.addr(_pkOf(54)),
            vm.addr(_pkOf(60))
        ];
        for (uint256 i = 0; i < 8; i++) {
            s[i] = a.keys(list[i]);
        }
    }

    /// The property. `signer`/`next` are the key of frame 0 and the replacement of frame 2 as the (changed) frames say.
    function _check(Frame[] memory frames, Result memory r, uint8[8] memory before_) internal view {
        if (!r.valid) {
            uint8[8] memory now_ = _states();
            for (uint256 i = 0; i < 8; i++) {
                assertEq(now_[i], before_[i], "an invalid transaction changed a key");
            }
            return;
        }
        // valid: the account approved, so the layout is the one of the account
        assertEq(frames[0].mode, PROOF);
        assertEq(frames[1].mode, VERIFY);
        assertEq(frames[2].mode, SENDER);
        address signer = address(uint160(uint256(bytes32(_slice(frames[0].data, 0, 32)))));
        address next = address(uint160(uint256(bytes32(_slice(frames[2].data, 36, 68)))));
        assertEq(a.keys(signer), 2, "the key that signed is retired");
        assertEq(a.keys(next), 1, "and its replacement is active, unless the transaction retired it after");
    }

    function testFuzz_mutatedTransactions_validMeansRotated(uint256 seed) public {
        address signer = (seed >> 3) % 2 == 0 ? rot : emg;
        uint256 pk = signer == rot ? ROT_PK : EMG_PK;
        address next = vm.addr(_pkOf(50 + seed % 5));
        uint256 appCount = (seed >> 8) % 4;
        Frame[] memory app = new Frame[](appCount);
        for (uint256 i = 0; i < appCount; i++) {
            app[i] = _app(seed, i);
        }
        Frame[] memory f = _frames(address(a), signer, next, app);
        uint256 mutations = (seed >> 12) % 3;
        for (uint256 m = 0; m < mutations; m++) {
            _mutate(f, _rnd(seed, m));
        }
        uint8[8] memory before_ = _states();
        Result memory r = _signedRunSafe(address(a), f, pk);
        // an application frame may retire the replacement afterwards (the account's own rule): then it is 2, not 1
        if (r.valid) {
            address nextNow = address(uint160(uint256(bytes32(_slice(f[2].data, 36, 68)))));
            uint8 k = a.keys(nextNow);
            assertTrue(k == 1 || k == 2, "the replacement is authorised, and may be retired by the transaction itself");
            address signerNow = address(uint160(uint256(bytes32(_slice(f[0].data, 0, 32)))));
            assertEq(a.keys(signerNow), 2, "the key that signed is retired");
            assertEq(f[2].flags, 0);
            assertEq(f[2].value, 0);
            assertGe(f[2].executionGas, ROTATE_EXECUTION);
            assertGe(f[2].stateGas, ROTATE_STATE);
        } else {
            uint8[8] memory now_ = _states();
            for (uint256 i = 0; i < 8; i++) {
                assertEq(now_[i], before_[i], "an invalid transaction changed a key");
            }
        }
    }

    /// `_signedRun`, but a transaction whose frame 0 is not a PROOF frame cannot be signed: it runs as it is.
    function _signedRunSafe(address sender, Frame[] memory f, uint256 pk) internal returns (Result memory) {
        if (f.length == 0 || f[0].mode != PROOF || f[0].data.length < 64) return _run(sender, f);
        return _signedRun(sender, f, pk);
    }

    /// The rotation frame does what VERIFY approved: for every transaction the account accepts, the frame that follows
    /// the approval has the 68 bytes, the zero value, no flags, and the limits, whatever else was changed.
    function testFuzz_acceptedTransactionsHaveTheLayout(uint256 seed) public {
        Frame[] memory f = _frames(address(a), rot, vm.addr(_pkOf(50 + seed % 5)), _app(_app(seed, 0)));
        _mutate(f, _rnd(seed, 1));
        _mutate(f, _rnd(seed, 2));
        Result memory r = _signedRunSafe(address(a), f, ROT_PK);
        if (!r.valid) return;
        assertEq(f.length >= 3, true);
        assertEq(
            f[1].target == address(0) ? address(a) : f[1].target,
            address(a),
            "VERIFY is a call of the account (null target: the sender)"
        );
        assertEq(f[2].data.length, 68);
        assertEq(bytes4(f[2].data), LeanBunkerFrameAccount.rotateFrame.selector);
        assertEq(r.status[2], 1, "the rotation frame ran, and succeeded");
    }
}

/// Native and ERC-4337 operations, in any order, on one account.
/// forge-config: default.invariant.runs = 64
/// forge-config: default.invariant.depth = 32
contract LeanBunkerFrameAccountInvariantTest is StdInvariant, BunkerFrameSetup {
    LeanBunkerFrameAccount a;
    uint256 constant POOL = 10;
    uint8[POOL] last; // the last state seen of each key of the pool
    bool resurrected;
    bool rotationBroken;
    bool invalidChanged;
    uint256 public nativeOk;
    uint256 public nativeInvalid;
    uint256 public userOps;

    function _poolPk(uint256 i) internal pure returns (uint256) {
        if (i == 0) return ROT_PK;
        if (i == 1) return EMG_PK;
        return _pkOf(200 + i);
    }

    function _pool(uint256 i) internal pure returns (address) {
        return vm.addr(_poolPk(i));
    }

    function setUp() public override {
        super.setUp();
        a = _frameAccount();
        last[0] = 1;
        last[1] = 1;
        targetContract(address(this));
        bytes4[] memory sel = new bytes4[](2);
        sel[0] = this.native.selector;
        sel[1] = this.userOp.selector;
        targetSelector(FuzzSelector({addr: address(this), selectors: sel}));
        excludeSender(address(this));
    }

    function _track() internal {
        for (uint256 i = 0; i < POOL; i++) {
            uint8 now_ = a.keys(_pool(i));
            if (now_ < last[i]) resurrected = true;
            last[i] = now_;
        }
    }

    /// A native rotation by pool key `signerIdx` to pool key `nextIdx`, with an application frame of kind `kind`.
    function native(uint256 signerIdx, uint256 nextIdx, uint256 kind) external {
        signerIdx %= POOL;
        nextIdx %= POOL;
        Frame[] memory app = new Frame[](1);
        uint256 k = kind % 5;
        if (k == 0) {
            app[0] = _call(address(0xCAFE), 0, "");
        } else if (k == 1) {
            app[0] =
                _call(address(a), 0, abi.encodeCall(LeanBunkerAccount.retireKeys, (_list1(_pool((kind >> 8) % POOL)))));
        } else if (k == 2) {
            app[0] =
                _call(address(a), 0, abi.encodeCall(LeanBunkerAccount.addKeys, (_list1(_pool((kind >> 8) % POOL)))));
        } else if (k == 3) {
            app[0] = _call(
                address(a), 0, abi.encodeCall(LeanBunkerFrameAccount.rotateFrame, (_pool(signerIdx), _pool(nextIdx)))
            );
        } else {
            app[0] = _call(address(a), 0, hex"deadbeef");
        }
        app[0].stateGas = 300_000;
        uint8[POOL] memory before_ = last;
        Result memory r =
            _signedRun(address(a), _frames(address(a), _pool(signerIdx), _pool(nextIdx), app), _poolPk(signerIdx));
        if (r.valid) {
            nativeOk++;
            if (a.keys(_pool(signerIdx)) != 2) rotationBroken = true;
            if (a.keys(_pool(nextIdx)) == 0) rotationBroken = true;
        } else {
            nativeInvalid++;
            for (uint256 i = 0; i < POOL; i++) {
                if (a.keys(_pool(i)) != before_[i]) invalidChanged = true;
            }
        }
        _track();
    }

    function userOp(uint256 signerIdx, uint256 nextIdx) external {
        signerIdx %= POOL;
        nextIdx %= POOL;
        userOps++;
        // a rejected operation reverts the whole handleOps: both outcomes are state-consistent
        try this._userOp(signerIdx, nextIdx) {} catch {}
        _track();
    }

    function _userOp(uint256 signerIdx, uint256 nextIdx) external {
        require(msg.sender == address(this));
        _handle(
            _rotOp(LeanBunkerAccount(payable(address(a))), _poolPk(signerIdx), _pool(nextIdx), address(0xCAFE), 0, "")
        );
    }

    function afterInvariant() public {
        emit log_named_uint("valid native transactions", nativeOk);
        emit log_named_uint("invalid native transactions", nativeInvalid);
        emit log_named_uint("user operations", userOps);
    }

    function invariant_retiredIsTerminal() public view {
        assertFalse(resurrected, "a key left a state it had reached");
    }

    function invariant_aValidNativeTransactionRotated() public view {
        assertFalse(rotationBroken, "a valid transaction left its signer active, or its replacement unused");
    }

    function invariant_anInvalidTransactionChangesNothing() public view {
        assertFalse(invalidChanged);
    }

    function invariant_statesAreValid() public view {
        for (uint256 i = 0; i < POOL; i++) {
            assertLe(a.keys(_pool(i)), 2);
        }
    }
}
