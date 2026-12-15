// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {FrameCode} from "../../src/frame/FrameCode.sol";

/// The code of yul/FrameHelper.yul, run instruction by instruction. Foundry's EVM has no EIP-8141, so the
/// runtime the accounts will reach by DELEGATECALL is executed here by an interpreter of the few instructions they
/// use, which stops on any other. It records the one instruction of EIP-8141 a call executes and its operands as
/// they are on the stack, and that is what the tests check: the right instruction, with its operands in the
/// order of the EIPs.
contract FrameHelperTest is Test {
    uint256 constant TXPARAM = 0xb0;
    uint256 constant FRAMEDATALOAD = 0xb1;
    uint256 constant FRAMEPARAM = 0xb3;
    uint256 constant HASCLAIM = 0xb4;
    uint256 constant APPROVE = 0xaa;
    uint256 constant SETSELFDELEGATE = 0xa7;

    struct Run {
        bool success; // the call returned or ended successfully
        bytes returned;
        uint256 instruction; // the instruction of EIP-8141 executed (at most one), or 0
        uint256[] operands; // its operands, from the top of the stack
        uint256 pushed; // what it pushed
    }

    function _word(bytes memory data, uint256 at) internal pure returns (uint256 word) {
        for (uint256 i = 0; i < 32; i++) {
            word = (word << 8) | (at + i < data.length ? uint8(data[at + i]) : 0);
        }
    }

    /// The helper's code on `data`. `answer` is what an instruction of EIP-8141 pushes.
    function _run(bytes memory data, uint256 answer) internal pure returns (Run memory run) {
        bytes memory code = FrameCode.FRAME_HELPER_RUNTIME;
        uint256[] memory stack = new uint256[](16);
        uint256 top = 0; // the number of items
        bytes memory memory_ = new bytes(64);
        uint256 pc = 0;
        for (uint256 steps = 0; steps < 200; steps++) {
            uint256 op = uint8(code[pc++]);
            if (op == 0x00) {
                run.success = true;
                return run;
            } else if (op == 0x5f) {
                stack[top++] = 0;
            } else if (op == 0x60) {
                stack[top++] = uint8(code[pc++]);
            } else if (op == 0x35) {
                stack[top - 1] = _word(data, stack[top - 1]);
            } else if (op == 0x1c) {
                // SHR: shift on top, value below
                stack[top - 2] = stack[top - 2] >> stack[top - 1];
                top--;
            } else if (op == 0x80) {
                stack[top] = stack[top - 1];
                top++;
            } else if (op == 0x90) {
                (stack[top - 1], stack[top - 2]) = (stack[top - 2], stack[top - 1]);
            } else if (op == 0x50) {
                top--;
            } else if (op == 0x14) {
                stack[top - 2] = stack[top - 1] == stack[top - 2] ? 1 : 0;
                top--;
            } else if (op == 0x57) {
                // JUMPI: destination on top, condition below
                if (stack[top - 2] != 0) {
                    pc = stack[top - 1];
                    require(uint8(code[pc]) == 0x5b, "a jump to what is not a JUMPDEST");
                }
                top -= 2;
            } else if (op == 0x5b) {
                // JUMPDEST
            } else if (op == 0x52) {
                // MSTORE: offset on top, value below
                require(stack[top - 1] == 0, "MSTORE elsewhere than at 0");
                bytes32 value = bytes32(stack[top - 2]);
                assembly ("memory-safe") {
                    mstore(add(memory_, 32), value)
                }
                top -= 2;
            } else if (op == 0xf3 || op == 0xfd) {
                // RETURN, REVERT: offset on top, length below
                require(stack[top - 1] == 0 && stack[top - 2] <= 64, "data from elsewhere than the start of memory");
                run.returned = new bytes(stack[top - 2]);
                for (uint256 i = 0; i < run.returned.length; i++) {
                    run.returned[i] = memory_[i];
                }
                run.success = op == 0xf3;
                return run;
            } else if (
                op == TXPARAM || op == FRAMEPARAM || op == HASCLAIM || op == APPROVE || op == SETSELFDELEGATE
                    || op == FRAMEDATALOAD
            ) {
                require(run.instruction == 0, "a second instruction of EIP-8141");
                run.instruction = op;
                uint256 inputs =
                    op == TXPARAM || op == SETSELFDELEGATE ? 1 : op == FRAMEPARAM || op == FRAMEDATALOAD ? 2 : 3;
                run.operands = new uint256[](inputs);
                for (uint256 i = 0; i < inputs; i++) {
                    run.operands[i] = stack[top - 1 - i];
                }
                top -= inputs;
                if (op == APPROVE) {
                    // it ends the call successfully, with the memory [offset, offset + length) as its data
                    require(run.operands[0] == 0 && run.operands[1] == 0, "APPROVE with data");
                    run.success = true;
                    return run;
                }
                if (op == SETSELFDELEGATE) {
                    run.success = run.operands[0] != 0;
                    return run;
                }
                stack[top++] = answer;
                run.pushed = answer;
            } else {
                revert(string.concat("an instruction the helper should not have: ", vm.toString(op)));
            }
        }
        revert("the helper does not end");
    }

    function _call(uint8 op, uint256 a, uint256 b, uint256 c) internal pure returns (bytes memory) {
        return abi.encodePacked(op, a, b, c);
    }

    /// 0x01: TXPARAM(a), and its value returned.
    function testFuzz_txParam(uint256 param, uint256 answer, uint256 b, uint256 c) public pure {
        Run memory run = _run(_call(1, param, b, c), answer);
        assertTrue(run.success);
        assertEq(run.instruction, TXPARAM);
        assertEq(run.operands.length, 1);
        assertEq(run.operands[0], param);
        assertEq(run.returned, abi.encode(answer));
    }

    /// 0x02: FRAMEPARAM, the frame index on top of the stack and the parameter below.
    function testFuzz_frameParam(uint256 param, uint256 frameIndex, uint256 answer, uint256 c) public pure {
        Run memory run = _run(_call(2, param, frameIndex, c), answer);
        assertTrue(run.success);
        assertEq(run.instruction, FRAMEPARAM);
        assertEq(run.operands[0], frameIndex, "the frame index, on top");
        assertEq(run.operands[1], param, "the parameter");
        assertEq(run.returned, abi.encode(answer));
    }

    /// 0x03: HASCLAIM, the verifier on top of the stack, then the key, then the message.
    function testFuzz_hasClaim(uint256 verifier, uint256 key, uint256 message, uint256 answer) public pure {
        Run memory run = _run(_call(3, verifier, key, message), answer);
        assertTrue(run.success);
        assertEq(run.instruction, HASCLAIM);
        assertEq(run.operands[0], verifier, "the verifier, on top");
        assertEq(run.operands[1], key, "the key");
        assertEq(run.operands[2], message, "the message");
        assertEq(run.returned, abi.encode(answer));
    }

    /// 0x04: APPROVE(offset 0, length 0, scope), which ends the call with no data.
    function testFuzz_approve(uint256 scope, uint256 b, uint256 c) public pure {
        Run memory run = _run(_call(4, scope, b, c), 0);
        assertTrue(run.success);
        assertEq(run.instruction, APPROVE);
        assertEq(run.operands[0], 0, "the offset, on top");
        assertEq(run.operands[1], 0, "the length");
        assertEq(run.operands[2], scope, "the scope");
        assertEq(run.returned.length, 0);
    }

    /// 0x05: SETSELFDELEGATE(a) of EIP-7851, which ends the call with no data.
    function testFuzz_setSelfDelegate(address delegate, uint256 b, uint256 c) public pure {
        uint256 target = uint256(uint160(delegate));
        Run memory run = _run(_call(5, target, b, c), 0);
        assertEq(run.success, delegate != address(0));
        assertEq(run.instruction, SETSELFDELEGATE);
        assertEq(run.operands.length, 1);
        assertEq(run.operands[0], target);
        assertEq(run.returned.length, 0);
    }

    /// 0x06: FRAMEDATALOAD takes the offset on top, then the frame index.
    function testFuzz_frameDataLoad(uint256 offset, uint256 frameIndex, uint256 answer, uint256 c) public pure {
        Run memory run = _run(_call(6, offset, frameIndex, c), answer);
        assertTrue(run.success);
        assertEq(run.instruction, FRAMEDATALOAD);
        assertEq(run.operands.length, 2);
        assertEq(run.operands[0], offset);
        assertEq(run.operands[1], frameIndex);
        assertEq(run.returned, abi.encode(answer));
    }

    /// Anything else reverts, and executes none of these instructions.
    function testFuzz_anyOtherCallReverts(uint8 op, uint256 a, uint256 b, uint256 c) public pure {
        vm.assume(op == 0 || op > 6);
        Run memory run = _run(_call(op, a, b, c), 1);
        assertFalse(run.success);
        assertEq(run.instruction, 0);
        assertEq(run.returned.length, 0);
    }

    function test_noCalldataReverts() public pure {
        Run memory run = _run("", 1);
        assertFalse(run.success);
        assertEq(run.instruction, 0);
    }

    /// Every instruction of the code, in a line: nothing that stores, calls, logs or creates.
    function test_theCodeIsOnlyWhatItShouldBe() public pure {
        bytes memory code = FrameCode.FRAME_HELPER_RUNTIME;
        uint256[256] memory count;
        for (uint256 i = 0; i < code.length; i++) {
            uint8 op = uint8(code[i]);
            count[op]++;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
        assertEq(count[TXPARAM], 1);
        assertEq(count[FRAMEDATALOAD], 1);
        assertEq(count[FRAMEPARAM], 1);
        assertEq(count[HASCLAIM], 1);
        assertEq(count[APPROVE], 1);
        assertEq(count[SETSELFDELEGATE], 1);
        // STOP PUSH0 PUSH1 CALLDATALOAD SHR DUP1 SWAP1 POP EQ JUMPI JUMPDEST MSTORE RETURN REVERT
        uint8[14] memory others = [0x00, 0x5f, 0x60, 0x35, 0x1c, 0x80, 0x90, 0x50, 0x14, 0x57, 0x5b, 0x52, 0xf3, 0xfd];
        uint256 total = 6;
        for (uint256 i = 0; i < others.length; i++) {
            total += count[others[i]];
        }
        uint256 all;
        for (uint256 op = 0; op < 256; op++) {
            all += count[op];
        }
        assertEq(all, total, "an instruction that is not one of these");
    }
}
