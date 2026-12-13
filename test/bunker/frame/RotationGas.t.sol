// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {LeanBunkerAccount} from "../../../src/LeanBunkerAccount.sol";
import {LeanBunkerFrameAccount} from "../../../src/frame/LeanBunkerFrameAccount.sol";

/// Stands for yul/BunkerFrameHelper.yul where the instructions of EIP-8141 are not available: the same dispatch, the
/// same call and return data, and where the helper executes an instruction (2 or 3 gas) this one executes a few
/// more operations. It answers as the rotation frame of a valid transaction asks.
contract StubHelper {
    fallback() external {
        assembly {
            let a := calldataload(1)
            let b := calldataload(33)
            switch shr(248, calldataload(0))
            case 1 {
                // TXPARAM: the current frame, the sender, the signature hash
                let v := 0
                switch a
                case 0x0A {
                    v := 2
                    if eq(caller(), 0xaa) { v := 1 } // the VERIFY frame
                }
                case 0x02 { v := address() }
                case 0x08 { v := 0x1234 }
                mstore(0, v)
                return(0, 32)
            }
            case 2 {
                // FRAMEPARAM(param a, frame b) of a valid transaction: PROOF, VERIFY, SENDER rotation
                let v := 0
                switch a
                case 0 { v := address() }
                case 1 { v := 100000 }
                case 2 { v := add(b, 1) }
                case 4 { v := 68 }
                case 9 { v := 97920 }
                if and(eq(a, 2), eq(b, 0)) { v := 3 }
                if and(eq(a, 2), eq(b, 1)) { v := 1 }
                if and(eq(a, 2), eq(b, 2)) { v := 2 }
                mstore(0, v)
                return(0, 32)
            }
            case 3 {
                mstore(0, 1)
                return(0, 32)
            }
            case 4 { return(0, 0) }
            case 5 {
                // FRAMEDATALOAD(offset a, frame b) of frame 2: rotateFrame(0xA11CE, 0xB0B)
                let v := 0
                switch a
                case 0 { v := shl(224, 0x29fd7991) }
                case 4 { v := 0xA11CE }
                case 36 { v := 0xB0B }
                mstore(0, v)
                return(0, 32)
            }
            default { revert(0, 0) }
        }
    }
}

/// Stands for the entry point of frame transactions (0xaa): it calls the VERIFY frame and counts its gas.
contract EntryProbe {
    function run(address account) external returns (uint256 used) {
        uint256 before = gasleft();
        LeanBunkerFrameAccount(payable(account)).verifyFrame();
        used = before - gasleft();
    }
}

/// The account with a probe: the account calls itself, as the SENDER frame does, and counts the gas of the call.
contract ProbeAccount is LeanBunkerFrameAccount {
    constructor(IEntryPoint entryPoint_, address verifier) LeanBunkerFrameAccount(entryPoint_, verifier) {}

    function probe(address signer, address next) external returns (uint256 used) {
        uint256 before = gasleft();
        (bool ok,) = address(this).call(abi.encodeCall(this.rotateFrame, (signer, next)));
        used = before - gasleft();
        require(ok, "rotateFrame failed");
    }
}

/// The execution gas of the rotation frame, for the derivation of its minimum (README, "The rotation frame's
/// gas"). Foundry prices operations as Cancun does, and EIP-8141 is priced by EIP-8037 and EIP-8038. This test runs
/// the real code of the account, through the real proxy, with the helper stubbed (its instructions are not available),
/// as a call of the account to itself, which is what the SENDER frame is, and measures it; it then adds what that
/// measure does not hold (the accesses that are cold in a frame, which Foundry's call from the account has warm) and
/// re-prices the two writes, as EIP-8038 does. The result corroborates the bound derived in the README; it does not
/// replace it, and no client has run it.
contract RotationGasTest is Test {
    uint256 constant ROTATE_EXECUTION_GAS = 100_000;

    ProbeAccount account;
    address rot = address(0xA11CE);
    address next = address(0xB0B);

    function setUp() public {
        EntryPoint ep = new EntryPoint();
        ProbeAccount real = new ProbeAccount(IEntryPoint(address(ep)), address(0x81a1));
        vm.etch(real.frameHelper(), address(new StubHelper()).code);
        address[] memory keys = new address[](1);
        keys[0] = rot;
        account = ProbeAccount(
            payable(address(new ERC1967Proxy(address(real), abi.encodeCall(LeanBunkerAccount.initialize, (keys)))))
        );
    }

    /// The measure, in Foundry's gas (Cancun prices): the call of the proxy (warm: the account calls itself), its
    /// SLOAD of the implementation (warm), the DELEGATECALL to the implementation (warm), the four helper calls
    /// (warm), two cold SLOADs of keys, the two SSTOREs, two LOG2, and the code of the account.
    function test_rotationGas() public {
        uint256 measured = account.probe(rot, next);
        assertEq(account.keys(rot), 2);
        assertEq(account.keys(next), 1);
        emit log_named_uint("measured: the call of the account to itself, Foundry gas (Cancun)", measured);

        // What the measure holds at a price that is not the protocol's, or at a warm price where the frame's is cold
        // (every number is the one of the EIPs, ethereum/EIPs 7dbd3287 for EIP-8141, EIP-8037, EIP-8038):
        //   SSTORE keys[signer] 1 -> 2, slot warm   Cancun 2,900    EIP-8038 100 + STORAGE_WRITE 10,000
        //   SSTORE keys[next]   0 -> 1, slot warm   Cancun 20,000   EIP-8038 100 + STORAGE_WRITE 10,000
        //                                           (its GAS_STORAGE_SET is state gas: 97,920, a pool of its own)
        //   the frame's entry: the account's access   warm 100: the account is tx.sender, so warm, but assume cold  3,000
        //   the proxy's SLOAD of the implementation   warm in the measure (the call that entered `probe` loaded it): cold 2,100
        //   the DELEGATECALL to the implementation    warm in the measure: cold COLD_ACCOUNT_ACCESS 3,000
        //   the first DELEGATECALL to the helper      warm in the measure: cold 3,000
        // The measure already holds, warm, the call of the proxy (100), the implementation (100), the helper (100).
        uint256 writesCancun = 2900 + 20_000;
        uint256 writesProtocol = 10_100 + 10_100;
        uint256 coldAdds = 3000 /* entry */ + (2100 - 100) /* implementation slot */ + (3000 - 100) /* implementation */
            + (3000 - 100) /* helper */ - 100; /* the proxy call, replaced by the entry access */
        uint256 adjusted = measured - writesCancun + writesProtocol + coldAdds;
        emit log_named_uint("re-priced and made cold (EIP-8038)", adjusted);

        // EIP-150: a call gets at most 63/64 of the gas that is left. The work of the account is nested in the proxy's
        // call, so the frame needs 64/63 of it, and the helper calls are nested in that again: their own need is a
        // few hundred, which the margin below holds.
        uint256 bound = (adjusted * 64 + 62) / 63;
        emit log_named_uint("with EIP-150's 63/64", bound);
        assertLt(bound, 50_000, "the bound is below half of the minimum");
        assertLt(bound * 2, ROTATE_EXECUTION_GAS, "a margin of two");
    }

    /// The VERIFY frame, and the whole validation prefix. Every account, slot and the helper are made cold, and the
    /// measure is Foundry's, at Cancun prices; the cold account access is 3,000 in EIP-8038, 2,600 there: +400 for
    /// each of the four (the account, the implementation, the helper; the helper's later calls are warm).
    function test_verifyGas() public {
        vm.etch(address(0xaa), address(new EntryProbe()).code);
        address impl = address(
            uint160(
                uint256(vm.load(address(account), 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc))
            )
        );
        vm.cool(address(account));
        vm.cool(impl);
        vm.cool(account.frameHelper());
        vm.coolSlot(address(account), 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc);
        bytes32 base = 0x0f2bcd2587afdbd855ad533b9b25471ecbec1fcf7a330f019d0cc94645445f00;
        vm.coolSlot(address(account), keccak256(abi.encode(rot, base)));
        vm.coolSlot(address(account), keccak256(abi.encode(next, base)));
        uint256 measured = EntryProbe(address(0xaa)).run(address(account));
        emit log_named_uint("verifyFrame, cold, Foundry gas (Cancun)", measured);
        // 13 helper calls... (counted by the stub's calls); the 63/64 rule over the nested implementation call
        uint256 adjusted = measured + 3 * 400;
        uint256 bound = (adjusted * 64 + 62) / 63;
        emit log_named_uint("verifyFrame re-priced, with EIP-150", bound);
        // the PROOF frame: the protocol's verifier is warm (100) and charges ECRECOVER's 3,000, and the frame is
        // charged its whole limit
        uint256 proofFrame = 3_000 + 100;
        emit log_named_uint("the validation prefix, at least (PROOF + VERIFY limits)", proofFrame + bound);
        assertLt(bound, 50_000, "VERIFY's need is below half of the cap of the public mempool");
        assertLt(
            proofFrame + 2 * bound, 100_000, "and a VERIFY limit of twice it leaves the prefix within MAX_VERIFY_GAS"
        );
    }
}
