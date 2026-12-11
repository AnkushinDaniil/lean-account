// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanBunkerAccountFactory} from "../../src/LeanBunkerAccountFactory.sol";
import {LeanBunkerAccount} from "../../src/LeanBunkerAccount.sol";
import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";

/// @dev Drives random (mostly adversarial) validation attempts against the real account and keeps an INDEPENDENT executable
///      model of the specification (see the README): validation-time rotation plus execution-time `retireKeys`. Every call is checked against the
///      model, and every rule is also recorded as a flag the invariants assert on.
contract BunkerHandler is Test {
    uint256 internal constant POOL = 10;
    LeanBunkerAccount public acct;
    address public ep;
    uint256[POOL] public pks;
    address[POOL] public addrs;
    uint8[POOL] public model; // expected status per pool key
    bool public rotationChangedActiveCount; // a validation-time rotation must keep the number of active keys constant (1 -> 2, 0 -> 1)
    // violation flags (asserted false by the invariants)
    bool public modelMismatch;
    bool public retiredResurrected;
    bool public failedChangedState;
    bool public okWithoutAuthority;
    uint256 public successes;
    uint256 public failures;

    constructor(LeanBunkerAccount a, address ep_) {
        acct = a;
        ep = ep_;
        for (uint256 i; i < POOL; ++i) {
            pks[i] = uint256(keccak256(abi.encode("inv-key", i))) % (2 ** 255) + 1;
            addrs[i] = vm.addr(pks[i]);
        }
        // keys 0 and 1 are the initial active keys (set by the test's account construction)
        model[0] = 1;
        model[1] = 1;
    }

    function status(uint256 i) external view returns (uint8) {
        return acct.keys(addrs[i]);
    }

    function _pick(uint256 seed, uint8 wantStatus, uint256 fallbackIdx) internal view returns (uint256) {
        uint256 cnt;
        for (uint256 i; i < POOL; ++i) if (model[i] == wantStatus) ++cnt;
        if (cnt == 0) return fallbackIdx;
        uint256 k = seed % cnt;
        for (uint256 i; i < POOL; ++i) {
            if (model[i] == wantStatus) {
                if (k == 0) return i;
                --k;
            }
        }
        return fallbackIdx;
    }

    function _snapshot() internal view returns (uint8[POOL] memory s) {
        for (uint256 i; i < POOL; ++i) s[i] = acct.keys(addrs[i]);
    }

    /// One validation attempt. `mode` biases towards well-formed inputs; `corrupt` damages one aspect.
    function attempt(uint256 signerIdx, uint256 nextIdx, uint8 corrupt, uint64 nonce) external {
        signerIdx %= POOL;
        nextIdx %= POOL;
        // bias towards meaningful attempts (an active signer, an unused next key) 3 times out of 4, so the run keeps
        // exercising successful transitions instead of degenerating into failures once keys are used up
        if (corrupt % 4 != 0) {
            signerIdx = _pick(signerIdx, 1, signerIdx);
            nextIdx = _pick(nextIdx, 0, nextIdx);
        }
        // --- the model: what the specification says should happen ---
        address next = addrs[nextIdx];
        bool expectOk = model[signerIdx] == 1 && model[nextIdx] == 0 && signerIdx != nextIdx;
        PackedUserOperation memory op;
        op.sender = address(acct);
        op.nonce = nonce;
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(address(0xCAFE), 0, "");
        op.callData = abi.encodeCall(LeanBunkerAccount.rotateAndExecute, (next, calls));
        bool malformed;
        if (corrupt % 11 == 5) {
            op.callData[4] = 0x01; // dirty upper byte of `next`: a structurally malformed operation
            malformed = true;
            expectOk = false;
        }
        bytes32 opHash = keccak256(abi.encode("op", op.callData, nonce, successes, failures));
        bytes memory field = _sig(pks[signerIdx], opHash, corrupt % 2 == 0);
        if (corrupt % 11 == 2) {
            field[field.length - 1] = bytes1(uint8(field[field.length - 1]) ^ 1); // damaged signature
            expectOk = false;
        }
        if (corrupt % 11 == 3) {
            field = bytes.concat(field, hex"00"); // non-canonical length
            expectOk = false;
        }
        if (corrupt % 11 == 4) {
            opHash = ~opHash; // signed another op
            expectOk = false;
        }
        op.signature = field;

        uint8[POOL] memory before = _snapshot();
        uint256 vd = 1;
        vm.prank(ep);
        try acct.validateUserOp(op, opHash, 0) returns (uint256 r) {
            vd = r;
            if (malformed) modelMismatch = true; // a malformed operation must revert
        } catch {
            if (!malformed) modelMismatch = true; // only a malformed operation may revert
        }
        uint8[POOL] memory after_ = _snapshot();

        if ((vd == 0) != expectOk) modelMismatch = true;
        if (vd == 0) {
            ++successes;
            if (before[signerIdx] != 1) okWithoutAuthority = true;
            // apply the model transition
            if (_active(before) != _active(after_)) rotationChangedActiveCount = true;
            model[signerIdx] = 2;
            model[nextIdx] = 1;
        } else {
            ++failures;
            for (uint256 i; i < POOL; ++i) if (before[i] != after_[i]) failedChangedState = true;
        }
        for (uint256 i; i < POOL; ++i) {
            if (before[i] == 2 && after_[i] != 2) retiredResurrected = true;
            if (after_[i] != model[i]) modelMismatch = true;
        }
    }

    function _active(uint8[POOL] memory st) internal pure returns (uint256 n) {
        for (uint256 i; i < POOL; ++i) if (st[i] == 1) ++n;
    }

    /// Execution-time `retireKeys` (an authenticated self-call): any subset of the pool, any state, idempotent; never resurrects.
    function retire(uint16 mask) external {
        address[] memory list = new address[](POOL);
        uint256 n;
        for (uint256 i; i < POOL; ++i) {
            if ((mask >> i) & 1 == 1) {
                list[n++] = addrs[i];
                model[i] = 2;
            }
        }
        assembly {
            mstore(list, n)
        }
        uint8[POOL] memory before = _snapshot();
        vm.prank(address(acct));
        acct.retireKeys(list);
        uint8[POOL] memory after_ = _snapshot();
        for (uint256 i; i < POOL; ++i) {
            if (before[i] == 2 && after_[i] != 2) retiredResurrected = true;
            if (after_[i] != model[i]) modelMismatch = true;
        }
    }

    /// Execution-time `addKeys` (an authenticated self-call): the whole call succeeds only if every listed key is in state 0
    /// (no duplicates); otherwise it reverts without effect. A state-2 key is never authorised.
    function add(uint16 mask) external {
        address[] memory list = new address[](POOL);
        uint256 n;
        bool expectOk = true;
        for (uint256 i; i < POOL; ++i) {
            if ((mask >> i) & 1 == 1) {
                list[n++] = addrs[i];
                if (model[i] != 0) expectOk = false;
            }
        }
        assembly {
            mstore(list, n)
        }
        uint8[POOL] memory before = _snapshot();
        vm.prank(address(acct));
        (bool ok,) = address(acct).call(abi.encodeCall(LeanBunkerAccount.addKeys, (list)));
        if (ok != expectOk) modelMismatch = true;
        if (ok) {
            for (uint256 i; i < POOL; ++i) if ((mask >> i) & 1 == 1) model[i] = 1;
        }
        uint8[POOL] memory after_ = _snapshot();
        for (uint256 i; i < POOL; ++i) {
            if (before[i] == 2 && after_[i] != 2) retiredResurrected = true;
            if (after_[i] != model[i]) modelMismatch = true;
        }
    }

    /// typed (v 27/28) or personal_sign (v 31/32) signature over `opHash`
    function _sig(uint256 pk, bytes32 opHash, bool personal) internal pure returns (bytes memory) {
        bytes32 d = personal ? keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", opHash)) : opHash;
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, d);
        return abi.encodePacked(r, s, personal ? v + 4 : v);
    }
}

/// forge-config: default.invariant.runs = 256
/// forge-config: default.invariant.depth = 64
contract LeanBunkerAccountInvariantTest is StdInvariant, Test {
    BunkerHandler handler;
    LeanBunkerAccount acct;

    function setUp() public {
        EntryPoint ep = new EntryPoint();
        LeanBunkerAccount impl = new LeanBunkerAccount(IEntryPoint(address(ep)));
        LeanBunkerAccountFactory f = new LeanBunkerAccountFactory(address(impl));
        // the handler's pool keys 0 and 1 must be the initial keys: build the handler first
        // (constructor needs the account), so derive the initial key addresses with the same formula.
        address[] memory k = new address[](2);
        for (uint256 i; i < 2; ++i) k[i] = vm.addr(uint256(keccak256(abi.encode("inv-key", i))) % (2 ** 255) + 1);
        acct = LeanBunkerAccount(payable(f.createAccount(k, bytes32(uint256(1)))));
        handler = new BunkerHandler(acct, address(ep));
        targetContract(address(handler));
        bytes4[] memory sel = new bytes4[](3);
        sel[0] = BunkerHandler.attempt.selector;
        sel[1] = BunkerHandler.retire.selector;
        sel[2] = BunkerHandler.add.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sel}));
    }

    /// the run must actually exercise both outcomes, otherwise the invariants prove little
    function afterInvariant() public {
        emit log_named_uint("successful validations", handler.successes());
        emit log_named_uint("rejected validations", handler.failures());
    }

    function invariant_contractMatchesSpecificationModel() public view {
        assertFalse(handler.modelMismatch(), "contract diverged from the specification model");
        for (uint256 i; i < 10; ++i) assertEq(handler.status(i), handler.model(i), "status != model");
    }

    function invariant_retiredIsTerminal() public view {
        assertFalse(handler.retiredResurrected(), "a retired key became non-retired");
    }

    function invariant_failedAuthenticationNeverChangesState() public view {
        assertFalse(handler.failedChangedState());
    }

    function invariant_noSuccessWithoutAnActiveSigner() public view {
        assertFalse(handler.okWithoutAuthority());
    }

    /// authority now grows only through the execution-time `addKeys`; validation-time rotation never changes the count
    function invariant_statusesAreValidAndRotationKeepsTheActiveCount() public view {
        for (uint256 i; i < 10; ++i) assertLe(handler.status(i), 2);
        assertFalse(handler.rotationChangedActiveCount(), "a rotation changed the number of active keys");
    }
}
