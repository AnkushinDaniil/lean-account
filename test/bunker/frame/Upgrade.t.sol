// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {BunkerFrameSetup} from "./BunkerFrameSetup.sol";
import {Frame} from "./BunkerFrameModel.sol";
import {LeanBunkerAccount} from "../../../src/LeanBunkerAccount.sol";
import {LeanBunkerAccountFactory} from "../../../src/LeanBunkerAccountFactory.sol";
import {LeanBunkerFrameAccount} from "../../../src/frame/LeanBunkerFrameAccount.sol";

/// Accounts of LeanBunkerAccount become accounts of LeanBunkerFrameAccount, and back, by the upgrade they have
/// (UUPS, from the account to itself), and keep the address, the key states and the registered hashes. A factory with
/// the combined implementation makes accounts that have both from the start. The factory contract is the existing one.
contract LeanBunkerFrameAccountUpgradeTest is BunkerFrameSetup {
    LeanBunkerAccount plainImpl;
    LeanBunkerAccountFactory plainFactory;
    LeanBunkerAccount a; // a plain account, from the plain factory
    address n1 = address(0x1001);
    address n2 = address(0x1002);
    address n3 = address(0x1003);
    bytes32 constant IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 constant HASH = keccak256("registered");

    function setUp() public override {
        super.setUp();
        plainImpl = new LeanBunkerAccount(IEntryPoint(address(ep)));
        plainFactory = new LeanBunkerAccountFactory(address(plainImpl));
        a = LeanBunkerAccount(payable(plainFactory.createAccount(_initKeys(), SALT)));
        ep.depositTo{value: 10 ether}(address(a));
        vm.deal(address(a), 1 ether);
    }

    function _implOf(address account) internal view returns (address) {
        return address(uint160(uint256(vm.load(account, IMPL_SLOT))));
    }

    function _pk(uint256 i) internal pure returns (uint256) {
        return _pkOf(100 + i);
    }

    function _k(uint256 i) internal pure returns (address) {
        return vm.addr(_pk(i));
    }

    /// The key states of every address the tests use, and whether HASH is registered.
    function _states() internal view returns (uint8[10] memory s, bool signedHash) {
        address[10] memory list = [rot, emg, _k(1), _k(2), _k(3), _k(4), _k(5), _k(6), n1, n2];
        for (uint256 i = 0; i < list.length; i++) {
            s[i] = a.keys(list[i]);
        }
        signedHash = a.signed(HASH);
    }

    function _assertSameStates(uint8[10] memory s, bool h) internal view {
        (uint8[10] memory t, bool h2) = _states();
        for (uint256 i = 0; i < 10; i++) {
            assertEq(t[i], s[i], "a key state");
        }
        assertEq(h2, h, "the registered hash");
    }

    function _upgradeBy4337(uint256 pk, address next, address newImpl) internal {
        _handle(_rotOp(a, pk, next, address(a), 0, abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (newImpl, ""))));
    }

    function _nativeRotation(address account, uint256 pk, address next, Frame[] memory app)
        internal
        returns (Result memory)
    {
        return _signedRun(account, _frames(account, vm.addr(pk), next, app), pk);
    }

    // ============================================================ up, and back

    /// A plain account with all three key states and a registered hash; upgraded; used both ways; and downgraded.
    function test_roundTrip_upgradeUseDowngrade() public {
        address account = address(a);
        // plain: rot -> K1 (HASH registered); emg stays active; K2.. never used
        _handle(_rotOp(a, ROT_PK, _k(1), address(a), 0, abi.encodeCall(LeanBunkerAccount.addSignedHash, (HASH))));
        (uint8[10] memory s0, bool h0) = _states();
        assertEq(s0[0], 2);
        assertEq(s0[1], 1);
        assertEq(s0[2], 1);

        // up, by the account's own upgrade, in an operation that also rotates (K1 -> K2)
        _upgradeBy4337(_pk(1), _k(2), address(harness));
        assertEq(address(a), account, "the address");
        assertEq(_implOf(account), address(harness));
        (uint8[10] memory s1,) = _states();
        assertEq(s1[2], 2, "K1 retired by the upgrade's operation");
        assertEq(s1[3], 1, "K2 active");
        assertEq(s1[0], s0[0]);
        assertEq(s1[1], s0[1]);
        assertTrue(a.signed(HASH));
        assertEq(address(a).balance, 1 ether);

        // a frame transaction, K2 -> K3, with an application call
        Result memory r = _nativeRotation(account, _pk(2), _k(3), _app(_call(address(0xCAFE), 1, "")));
        assertTrue(r.valid, r.why);
        assertEq(a.keys(_k(2)), 2);
        assertEq(a.keys(_k(3)), 1);
        assertEq(address(0xCAFE).balance, 1);

        // a user operation, K3 -> K4
        _rotate(a, _pk(3), _k(4));
        assertEq(a.keys(_k(3)), 2);
        assertEq(a.keys(_k(4)), 1);

        // the emergency key, natively
        r = _nativeRotation(account, EMG_PK, _k(5), new Frame[](0));
        assertTrue(r.valid, r.why);
        assertEq(a.keys(emg), 2);

        // down: a frame transaction whose application frame downgrades the account (K4 signs, rotates to K6)
        (uint8[10] memory s2, bool h2) = _states();
        Frame memory down =
            _call(account, 0, abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (address(plainImpl), "")));
        r = _nativeRotation(account, _pk(4), _k(6), _app(down));
        assertTrue(r.valid, r.why);
        assertEq(r.status[3], 1, "the downgrade ran");
        assertEq(_implOf(account), address(plainImpl));
        assertEq(address(a), account);
        // the states: the rotation of that transaction, and nothing else
        (uint8[10] memory s3, bool h3) = _states();
        assertEq(s3[5], 2, "K4 retired");
        assertEq(s3[7], 1, "K6 active");
        assertEq(s3[6], s2[6], "K5 as it was");
        assertTrue(h3 && h2);
        h0;

        // plain again: user operations work, and the frame transaction does not exist
        _rotate(a, _pk(5), _k(7));
        assertEq(a.keys(_k(5)), 2);
        (bool ok,) = account.call(abi.encodeCall(LeanBunkerFrameAccount.minimumRotationLimits, ()));
        assertFalse(ok, "no frame functions on the plain implementation");
        // and up again, with the same keys
        _upgradeBy4337(_pk(6), _k(8), address(realImpl));
        assertEq(_implOf(account), address(realImpl));
        assertEq(a.keys(_k(6)), 2);
        assertEq(a.keys(_k(7)), 1);
        assertEq(a.keys(_k(8)), 1);
        assertTrue(a.signed(HASH));
        (uint256 e, uint256 st) = LeanBunkerFrameAccount(payable(account)).minimumRotationLimits();
        assertEq(e + st, 100_000 + 97_920);
    }

    function test_upgrade_changesNothingByItself() public {
        _handle(_rotOp(a, ROT_PK, _k(1), address(a), 0, abi.encodeCall(LeanBunkerAccount.addSignedHash, (HASH))));
        (uint8[10] memory before_, bool h) = _states();
        // the upgrade operation rotates (K1 -> K2): apart from that, the states are the ones before
        _upgradeBy4337(_pk(1), _k(2), address(realImpl));
        (uint8[10] memory after_,) = _states();
        for (uint256 i = 0; i < 10; i++) {
            if (i == 2 || i == 3) continue;
            assertEq(after_[i], before_[i]);
        }
        assertTrue(h && a.signed(HASH));
    }

    /// The same, the other way: a frame transaction that upgrades, and nothing else changes.
    function test_upgrade_byAFrameTransaction() public {
        // the account starts combined (the factory of this test's `impl`), is downgraded, and upgraded natively?
        // A plain account cannot send a frame transaction: it has no VERIFY frame. It is upgraded first.
        _upgradeBy4337(ROT_PK, _k(1), address(harness));
        (uint8[10] memory s0,) = _states();
        Frame memory down =
            _call(address(a), 0, abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (address(plainImpl), "")));
        Result memory r = _nativeRotation(address(a), _pk(1), _k(2), _app(down));
        assertTrue(r.valid, r.why);
        (uint8[10] memory s1,) = _states();
        assertEq(s1[2], 2);
        assertEq(s1[3], 1);
        assertEq(s1[0], s0[0]);
        assertEq(s1[1], s0[1]);
        assertEq(_implOf(address(a)), address(plainImpl));
    }

    function test_upgrade_aKeyRetiredBeforeTheUpgradeStaysRetired() public {
        _rotate(a, ROT_PK, _k(1));
        _upgradeBy4337(_pk(1), _k(2), address(harness));
        Frame[] memory f = _frames(address(a), rot, _k(3));
        f = _sign(address(a), f, ROT_PK);
        _begin(address(a), f);
        model.setCurrent(1);
        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(abi.encodeWithSelector(LeanBunkerFrameAccount.InvalidRotation.selector, rot, _k(3)));
        LeanBunkerFrameAccount(payable(address(a))).verifyFrame();
    }

    // ============================================================ the factory

    function test_factory_aFactoryOfTheCombinedImplementationMakesNativeAccounts() public {
        LeanBunkerAccountFactory combined = new LeanBunkerAccountFactory(address(harness)); // the existing contract
        LeanBunkerFrameAccount c = LeanBunkerFrameAccount(payable(combined.createAccount(_initKeys(), SALT)));
        assertEq(_implOf(address(c)), address(harness));
        assertTrue(address(c) != address(a), "another implementation, another address");
        Result memory r = _signedRun(address(c), _frames(address(c), rot, n1), ROT_PK);
        assertTrue(r.valid, r.why);
        assertEq(c.keys(rot), 2);
        assertEq(c.keys(n1), 1);
        // and user operations, from the start
        vm.deal(address(c), 1 ether);
        ep.depositTo{value: 10 ether}(address(c));
        _handle(_rotOp(LeanBunkerAccount(payable(address(c))), EMG_PK, n2, address(0xCAFE), 1, ""));
        assertEq(c.keys(emg), 2);
        assertEq(c.keys(n2), 1);
    }

    function test_factory_theExistingFactoryIsUnchanged() public view {
        assertEq(plainFactory.ACCOUNT_IMPLEMENTATION(), address(plainImpl));
        assertEq(_implOf(address(a)), address(plainImpl));
    }
}
