// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {BunkerSetup} from "../utils/BunkerSetup.sol";
import {LeanBunkerAccount} from "../../src/LeanBunkerAccount.sol";

/// @dev A deliberately NON-compliant "account" used as a negative control: the checker below must flag it.
contract ViolatingValidator {
    mapping(uint256 => uint256) public store;

    function validate(address other) external view returns (uint256 x) {
        x = block.timestamp + address(0xdead).balance + uint256(uint160(tx.origin)) + block.number + gasleft();
        x += other.code.length;
        (bool ok, bytes memory r) = other.staticcall(abi.encodeWithSignature("store(uint256)", 1)); // foreign storage via a call
        ok;
        x += r.length;
    }
}

/// ERC-7562 (validation-scope rules) evidence for the account's validation phase.
///
/// WHAT THIS IS: an opcode-level trace of `validateUserOp` on the real account through the real proxy (Foundry debug trace),
/// checked against the account-side rules of ERC-7562: banned opcodes (OP-011), GAS only before a CALL-family opcode (OP-012),
/// no CREATE/CREATE2 (OP-031 concerns factories), storage touched only in the account's own context (STO-010), calls only to
/// precompiles, the EntryPoint (ETH prefund, OP-061) and the proxy's own implementation (DELEGATECALL).
/// WHAT THIS IS NOT: a run through a real bundler's tracer (e.g. the reference bundler / rundler / alto). That has NOT been done.
/// A negative control proves the checker detects violations.
contract LeanBunkerAccountErc7562Test is BunkerSetup {
    LeanBunkerAccount a;

    function setUp() public override {
        super.setUp();
        a = _newAccount();
    }

    /// The debug trace needs the tracer, which only `-vvv` starts: without it these tests are skipped, and
    /// `forge test --match-contract LeanBunkerAccountErc7562Test -vvv` runs them.
    function _requireTracer() internal {
        try vm.startDebugTraceRecording() {
            vm.stopAndReturnDebugTraceRecording();
        } catch {
            vm.skip(true, "needs the tracer: run with -vvv");
        }
    }

    function _isBanned(uint8 op) internal pure returns (bool) {
        return op == 0x3a /*GASPRICE*/ || op == 0x45 /*GASLIMIT*/ || op == 0x44 /*PREVRANDAO*/ || op == 0x42 /*TIMESTAMP*/
            || op == 0x48 /*BASEFEE*/ || op == 0x40 /*BLOCKHASH*/ || op == 0x43 /*NUMBER*/ || op == 0x47 /*SELFBALANCE*/
            || op == 0x31 /*BALANCE*/ || op == 0x32 /*ORIGIN*/ || op == 0x41 /*COINBASE*/ || op == 0x49 /*BLOBHASH*/
            || op == 0x4a /*BLOBBASEFEE*/ || op == 0xf0 /*CREATE*/ || op == 0xf5 /*CREATE2*/ || op == 0xff /*SELFDESTRUCT*/
            || op == 0xfe; /*INVALID*/
    }

    function _isCall(uint8 op) internal pure returns (bool) {
        return op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xfa;
    }

    /// @return count number of violations; `first` describes the first one
    function _scan(
        Vm.DebugStep[] memory steps,
        address account,
        address entryPoint,
        address implementation,
        uint64 minDepth
    ) internal pure returns (uint256 count, string memory first) {
        for (uint256 i; i < steps.length; ++i) {
            Vm.DebugStep memory s = steps[i];
            // depth 1 is the test harness itself (the pranked call into the account); the EntryPoint is trusted infrastructure and
            // its own execution (receiving the prefund) is outside the account's rules
            if (s.depth < minDepth || s.contractAddr == entryPoint) continue;
            string memory v;
            if (_isBanned(s.opcode)) {
                v = string.concat("banned opcode 0x", _hex(s.opcode));
            } else if (s.opcode == 0x5a && !(i + 1 < steps.length && _isCall(steps[i + 1].opcode))) {
                v = "GAS not followed by a CALL-family opcode";
            } else if ((s.opcode == 0x54 || s.opcode == 0x55) && s.contractAddr != account) {
                v = "storage access outside the account's own context";
            } else if (_isCall(s.opcode) && s.stack.length >= 2) {
                address target = address(uint160(s.stack[1]));
                bool precompile = uint160(target) >= 1 && uint160(target) <= 9;
                bool okTarget = precompile || target == entryPoint || (s.opcode == 0xf4 && target == implementation);
                if (s.opcode == 0xf2) {
                    v = "CALLCODE";
                } else if (!okTarget) {
                    v = string.concat("call to a non-allowed target, opcode 0x", _hex(s.opcode));
                } else if (s.opcode == 0xf1 && target != entryPoint && uint256(s.stack[2]) != 0) {
                    v = "value transfer to a non-EntryPoint address";
                }
            } else if (s.opcode == 0x3b || s.opcode == 0x3c || s.opcode == 0x3f) {
                address target = address(uint160(s.stack[0]));
                if (target != implementation && target != entryPoint && target != account) {
                    v = "EXTCODE* on an address other than the implementation/EntryPoint/account";
                }
            }
            if (bytes(v).length != 0) {
                if (count == 0) first = v;
                ++count;
            }
        }
    }

    function _hex(uint8 b) internal pure returns (string memory) {
        bytes memory h = "0123456789abcdef";
        bytes memory out = new bytes(2);
        out[0] = h[b >> 4];
        out[1] = h[b & 0x0f];
        return string(out);
    }

    function _trace(PackedUserOperation memory op, uint256 missingFunds)
        internal
        returns (Vm.DebugStep[] memory steps)
    {
        bytes32 h = ep.getUserOpHash(op);
        vm.prank(address(ep));
        vm.startDebugTraceRecording();
        a.validateUserOp(op, h, missingFunds);
        steps = vm.stopAndReturnDebugTraceRecording();
    }

    function _assertCompliant(Vm.DebugStep[] memory steps, string memory what) internal view {
        assertGt(steps.length, 100, "trace should contain the whole validation");
        (uint256 n, string memory first) = _scan(steps, address(a), address(ep), address(impl), 2);
        assertEq(n, 0, string.concat(what, ": ERC-7562 violation: ", first));
    }

    function test_checkerDetectsViolations_negativeControl() public {
        _requireTracer();
        ViolatingValidator bad = new ViolatingValidator();
        ViolatingValidator other = new ViolatingValidator();
        vm.startDebugTraceRecording();
        bad.validate(address(other));
        Vm.DebugStep[] memory steps = vm.stopAndReturnDebugTraceRecording();
        (uint256 n,) = _scan(steps, address(bad), address(ep), address(0), 2);
        assertGe(n, 5, "timestamp, balance, origin, number, gas, foreign call must all be flagged");
    }

    function test_validation_normalRotation_isCompliant() public {
        _requireTracer();
        PackedUserOperation memory op = _signed(_op(address(a), _cd(address(0x1001), address(0xCAFE), 1, "")), ROT_PK);
        _assertCompliant(_trace(op, 0.001 ether), "normal rotation with prefund");
        assertEq(a.keys(address(0x1001)), 1, "the traced call really rotated");
    }

    function test_validation_emergencyRotation_isCompliant() public {
        _requireTracer();
        PackedUserOperation memory op = _signed(
            _op(address(a), _retireCd(address(a), address(0x1001), _list2(address(0x2001), rot))), EMG_PK, PERSONAL
        );
        _assertCompliant(_trace(op, 0.001 ether), "emergency rotation, personal_sign type, retireKeys in calldata");
        assertEq(a.keys(emg), 2);
        assertEq(a.keys(address(0x1001)), 1);
        assertEq(a.keys(address(0x2001)), 0, "additional retirement is execution-time: validation did not touch it");
    }

    function test_validation_failurePaths_areCompliant() public {
        _requireTracer();
        PackedUserOperation memory op = _signed(_op(address(a), _cd(address(0x1001), address(0xCAFE), 1, "")), _pkOf(3)); // unauthorised
        _assertCompliant(_trace(op, 0), "unauthorised signer");
        PackedUserOperation memory junk = _op(address(a), _cd(address(0x1001), address(0xCAFE), 1, ""));
        junk.signature = hex"1234";
        // a malformed signature exits before ecrecover: a shorter trace, still no violations
        bytes32 h = ep.getUserOpHash(junk);
        vm.prank(address(ep));
        vm.startDebugTraceRecording();
        a.validateUserOp(junk, h, 0);
        Vm.DebugStep[] memory steps = vm.stopAndReturnDebugTraceRecording();
        (uint256 n, string memory first) = _scan(steps, address(a), address(ep), address(impl), 2);
        assertEq(n, 0, first);
    }

    /// storage touched during validation is exactly the account's own `keys` entries (ERC-7201 namespace) plus the proxy's
    /// implementation slot read: record state diffs and check every touched slot belongs to the account address.
    function test_validation_storageTouchedBelongsToTheAccountOnly() public {
        PackedUserOperation memory op =
            _signed(_op(address(a), _retireCd(address(a), address(0x1001), _list1(address(0x2001)))), EMG_PK);
        bytes32 h = ep.getUserOpHash(op);
        vm.prank(address(ep));
        vm.startStateDiffRecording();
        a.validateUserOp(op, h, 0);
        Vm.AccountAccess[] memory acc = vm.stopAndReturnStateDiff();
        uint256 writes;
        for (uint256 i; i < acc.length; ++i) {
            for (uint256 j; j < acc[i].storageAccesses.length; ++j) {
                assertEq(acc[i].storageAccesses[j].account, address(a), "storage of another contract touched");
                if (acc[i].storageAccesses[j].isWrite) ++writes;
            }
        }
        assertEq(writes, 2, "exactly: signer retired, next authorised; nothing else is written");
    }
}
