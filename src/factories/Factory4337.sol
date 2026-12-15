// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BootloaderFactory} from "../BootloaderFactory.sol";
import {ENTRY_POINT_V09} from "../boot/Boot4337.sol";
import {FactoryAdapter} from "./FactoryAdapter.sol";

/// @notice Use this address as the first 20 bytes of ERC-4337 initCode.
contract Factory4337 is FactoryAdapter {
    // EntryPoint v0.9 deploys SenderCreator as its first CREATE. No EntryPoint call during validation.
    address private constant SENDER_CREATOR =
        address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", address(ENTRY_POINT_V09), hex"01")))));

    error NotSenderCreator();

    constructor(BootloaderFactory issuer) FactoryAdapter(issuer) {}

    function _checkCaller() internal view override {
        require(msg.sender == SENDER_CREATOR, NotSenderCreator());
    }
}
