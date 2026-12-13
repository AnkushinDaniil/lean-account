// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {LeanBunkerAccount} from "../../../src/LeanBunkerAccount.sol";
import {LeanBunkerFrameAccount} from "../../../src/frame/LeanBunkerFrameAccount.sol";
import {BunkerFrameCode} from "../../../src/frame/BunkerFrameCode.sol";
import {StubHelper, EntryProbe} from "./RotationGas.t.sol";

/// Logs every call it gets, then answers as the stub does (a valid transaction's answers).
contract RecordingHelper {
    event Called(bytes data);

    address immutable STUB;

    constructor(address stub) {
        STUB = stub;
    }

    fallback() external {
        emit Called(msg.data);
        (bool ok, bytes memory out) = STUB.delegatecall(msg.data);
        assembly ("memory-safe") {
            if iszero(ok) { revert(0, 0) }
            return(add(out, 32), mload(out))
        }
    }
}

/// The real contract and the real helper meet at their calldata: the account's calls, one by one, as
/// yul/BunkerFrameHelper.yul reads them (test/bunker/frame/BunkerFrameHelper.t.sol runs that code on this layout).
contract BunkerFrameCallsTest is Test {
    LeanBunkerFrameAccount account;
    address helper;
    address rot = address(0xA11CE);
    address next = address(0xB0B);
    address constant SECP = address(0x81a1);

    function setUp() public {
        EntryPoint ep = new EntryPoint();
        LeanBunkerFrameAccount real = new LeanBunkerFrameAccount(IEntryPoint(address(ep)), SECP);
        helper = real.frameHelper();
        vm.etch(helper, address(new RecordingHelper(address(new StubHelper()))).code);
        // the immutable STUB is in the code of RecordingHelper, which vm.etch copies: it points to the stub
        address[] memory keys = new address[](1);
        keys[0] = rot;
        account = LeanBunkerFrameAccount(
            payable(address(new ERC1967Proxy(address(real), abi.encodeCall(LeanBunkerAccount.initialize, (keys)))))
        );
        vm.etch(address(0xaa), address(new EntryProbe()).code);
    }

    function _calls() internal returns (bytes[] memory calls) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        calls = new bytes[](logs.length);
        for (uint256 i = 0; i < logs.length; i++) {
            assertEq(logs[i].emitter, address(account), "a delegatecall: the account is the emitter");
            calls[i] = abi.decode(logs[i].data, (bytes));
        }
    }

    function _txParam(uint256 p) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(1), p);
    }

    function _frameParam(uint256 p, uint256 f) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(2), p, f);
    }

    function _frameData(uint256 f, uint256 offset) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(5), offset, f);
    }

    function test_rotateFrame_callsTheHelperAsDocumented() public {
        vm.recordLogs();
        vm.prank(address(account));
        // the events of the rotation are logs too: they are not the helper's
        account.rotateFrame(rot, next);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes[] memory calls = new bytes[](4);
        uint256 n;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == RecordingHelper.Called.selector) calls[n++] = abi.decode(logs[i].data, (bytes));
        }
        assertEq(n, 4);
        assertEq(calls[0], _txParam(0x0A), "TXPARAM_CURRENT_FRAME_INDEX");
        assertEq(calls[1], _txParam(0x02), "TXPARAM_SENDER");
        assertEq(calls[2], _txParam(0x08), "TXPARAM_SIG_HASH");
        assertEq(
            calls[3],
            abi.encodePacked(uint8(3), uint256(uint160(SECP)), uint256(uint160(rot)), uint256(0x1234)),
            "HASCLAIM(secp256k1 verifier, signer, signature hash): the hash itself, not the zero sentinel"
        );
    }

    function test_verifyFrame_callsTheHelperAsDocumented() public {
        vm.recordLogs();
        EntryProbe(address(0xaa)).run(address(account));
        bytes[] memory calls = _calls();
        uint256 i;
        assertEq(calls[i++], _txParam(0x0A), "the current frame");
        assertEq(calls[i++], _frameParam(0x02, 1), "mode of frame 1: VERIFY");
        assertEq(calls[i++], _frameParam(0x02, 0), "mode of frame 0: PROOF");
        assertEq(calls[i++], _frameParam(0x02, 2), "mode of frame 2: SENDER");
        assertEq(calls[i++], _frameParam(0x00, 2), "resolved target of frame 2");
        assertEq(calls[i++], _frameParam(0x03, 2), "flags");
        assertEq(calls[i++], _frameParam(0x08, 2), "value");
        assertEq(calls[i++], _frameParam(0x01, 2), "execution gas limit");
        assertEq(calls[i++], _frameParam(0x09, 2), "state gas limit");
        assertEq(calls[i++], _frameParam(0x04, 2), "data length");
        assertEq(calls[i++], _frameData(2, 0), "FRAMEDATALOAD(offset 0, frame 2): the selector");
        assertEq(calls[i++], _frameData(2, 4), "the signer");
        assertEq(calls[i++], _frameData(2, 36), "the replacement");
        assertEq(calls[i++], _txParam(0x08), "the signature hash");
        assertEq(
            calls[i++],
            abi.encodePacked(uint8(3), uint256(uint160(SECP)), uint256(uint160(rot)), uint256(0x1234)),
            "HASCLAIM"
        );
        assertEq(calls[i++], abi.encodePacked(uint8(4), uint256(3)), "APPROVE(execution and payment), the last call");
        assertEq(i, calls.length, "and nothing else");
    }
}
