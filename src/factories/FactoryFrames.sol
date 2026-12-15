// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BootloaderFactory} from "../BootloaderFactory.sol";
import {FrameValidation} from "../frame/FrameValidation.sol";
import {FactoryAdapter} from "./FactoryAdapter.sol";

/// @notice A DEFAULT frame calls this adapter through the protocol entry point.
contract FactoryFrames is FactoryAdapter {
    constructor(BootloaderFactory issuer) FactoryAdapter(issuer) {}

    function _checkCaller() internal view override {
        require(msg.sender == address(0xaa), FrameValidation.NotFrameEntryPoint());
    }
}
