// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanBunkerFrameAccount} from "../../../src/frame/LeanBunkerFrameAccount.sol";

/// One frame of a transaction: `[mode, flags, target, [execution, state], value, data]`. A zero target is the
/// null target of EIP-8141, which stands for the sender.
struct Frame {
    uint8 mode;
    uint8 flags;
    address target;
    uint256 executionGas;
    uint256 stateGas;
    uint256 value;
    bytes data;
}

/// @notice The part of EIP-8141 (ethereum/EIPs 7dbd3287) that LeanBunkerFrameAccount sees: the frames of one
///         transaction, and the instructions that read them and approve, answered as the protocol answers them
///         (an instruction halts outside a frame transaction, for a frame that does not exist, and for the data
///         of a PROOF frame). The driver of test/bunker/frame/BunkerFrameSetup.sol runs the frames; this contract
///         is only what the account asks.
/// @dev    It is not the protocol. It has no gas, no nonce and no payment, and the signature hash is a value the
///         driver computes over the frames (see there). TXPARAM and FRAMEPARAM answer the parameters the account
///         reads and halt on the others.
contract BunkerFrameModel {
    uint256 constant APPROVE_PAYMENT = 1;
    uint256 constant APPROVE_EXECUTION = 2;

    bool public inTransaction;
    address public sender;
    bytes32 public sigHash;
    uint256 public current;
    Frame[] frames;
    mapping(bytes32 => bool) claims;
    bool public senderApproved;
    address public payer;
    /// How many times APPROVE was called, and succeeded.
    uint256 public approvals;
    uint256 transaction;

    /// An instruction halts.
    error Halt(string why);
    /// APPROVE reverts.
    error ApproveReverts(string why);

    function begin(address sender_, bytes32 sigHash_, Frame[] calldata frames_) external {
        transaction++;
        (sender, sigHash, inTransaction, current) = (sender_, sigHash_, true, 0);
        (senderApproved, payer, approvals) = (false, address(0), 0);
        delete frames;
        for (uint256 i = 0; i < frames_.length; i++) {
            frames.push(frames_[i]);
        }
    }

    function end() external {
        inTransaction = false;
    }

    function setCurrent(uint256 index) external {
        current = index;
    }

    function addClaim(address verifier, bytes32 key, bytes32 message) external {
        claims[keccak256(abi.encode(transaction, verifier, key, message))] = true;
    }

    function _requireInTransaction() private view {
        require(inTransaction, Halt("not a frame transaction"));
    }

    function _resolved(uint256 index) private view returns (address) {
        address target = frames[index].target;
        return target == address(0) ? sender : target;
    }

    function txParam(uint256 param) external view returns (uint256) {
        _requireInTransaction();
        if (param == 0x02) return uint256(uint160(sender));
        if (param == 0x08) return uint256(sigHash);
        if (param == 0x09) return frames.length;
        if (param == 0x0A) return current;
        revert Halt("TXPARAM: not modelled");
    }

    function frameParam(uint256 param, uint256 index) external view returns (uint256) {
        _requireInTransaction();
        require(index < frames.length, Halt("FRAMEPARAM: out of bounds"));
        Frame storage f = frames[index];
        if (param == 0x00) return uint256(uint160(_resolved(index)));
        if (param == 0x01) return f.executionGas;
        if (param == 0x02) return f.mode;
        if (param == 0x03) return f.flags;
        if (param == 0x04) return f.data.length;
        if (param == 0x06) return f.flags & 3;
        if (param == 0x07) return (f.flags >> 2) & 1;
        if (param == 0x08) return f.value;
        if (param == 0x09) return f.stateGas;
        revert Halt("FRAMEPARAM: not modelled");
    }

    /// FRAMEDATALOAD, as `frame_data` of EIP-8141 defines it, and as CALLDATALOAD reads: zero past the end.
    function frameData(uint256 index, uint256 offset) external view returns (bytes32 word) {
        _requireInTransaction();
        require(index < frames.length && frames[current].mode != 3 && frames[index].mode != 3, Halt("FRAMEDATALOAD"));
        bytes storage data = frames[index].data;
        for (uint256 i = 0; i < 32; i++) {
            word = word << 8;
            if (offset + i < data.length) word |= bytes32(uint256(uint8(data[offset + i])));
        }
    }

    function hasClaim(address verifier, bytes32 key, bytes32 message) external view returns (bool) {
        _requireInTransaction();
        return claims[keccak256(abi.encode(transaction, verifier, key, message))];
    }

    /// APPROVE, by the account that runs the frame (the caller): its rules, in the order of the EIP.
    function approve(uint256 scope) external {
        _requireInTransaction();
        address target = _resolved(current);
        require(msg.sender == target, ApproveReverts("ADDRESS is not the resolved target"));
        uint256 allowed = frames[current].flags & 3;
        require(scope != 0 && scope & ~allowed == 0, ApproveReverts("the flags do not allow this scope"));
        if (scope == APPROVE_EXECUTION) {
            require(!senderApproved, ApproveReverts("the sender has approved already"));
            require(target == sender, ApproveReverts("only the sender approves execution"));
            senderApproved = true;
        } else if (scope == APPROVE_PAYMENT) {
            require(payer == address(0), ApproveReverts("a payer has approved already"));
            require(senderApproved, ApproveReverts("the sender has not approved"));
            payer = target;
        } else {
            require(!senderApproved && payer == address(0), ApproveReverts("approved already"));
            require(target == sender, ApproveReverts("only the sender approves execution"));
            senderApproved = true;
            payer = target;
        }
        approvals++;
    }
}

/// @notice LeanBunkerFrameAccount with its instructions answered by a BunkerFrameModel. Everything else is the
///         contract's own code.
contract LeanBunkerFrameAccountHarness is LeanBunkerFrameAccount {
    BunkerFrameModel immutable MODEL;

    constructor(IEntryPoint entryPoint_, address secp256k1Verifier_, BunkerFrameModel model)
        LeanBunkerFrameAccount(entryPoint_, secp256k1Verifier_)
    {
        MODEL = model;
    }

    function _txParam(uint256 param) internal view override returns (uint256) {
        return MODEL.txParam(param);
    }

    function _frameParam(uint256 param, uint256 frameIndex) internal view override returns (uint256) {
        return MODEL.frameParam(param, frameIndex);
    }

    function _frameData(uint256 frameIndex, uint256 offset) internal view override returns (bytes32) {
        return MODEL.frameData(frameIndex, offset);
    }

    function _hasClaim(address verifier, bytes32 key, bytes32 message) internal view override returns (bool) {
        return MODEL.hasClaim(verifier, key, message);
    }

    function _approve(uint256 scope) internal override {
        MODEL.approve(scope);
    }
}
