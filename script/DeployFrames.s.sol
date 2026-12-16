// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {FrameCode} from "../src/libraries/FrameCode.sol";
import {UniversalAccountFactory} from "../src/UniversalAccountFactory.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

abstract contract FrameDeployment is DeterministicDeploy {
    function _deployFrames() internal returns (address factory, address account, address frameHelper) {
        vm.startBroadcast();
        frameHelper = _create2(FrameCode.FRAME_HELPER);
        factory = _create2(abi.encodePacked(type(UniversalAccountFactory).creationCode, abi.encode(frameHelper)));
        vm.stopBroadcast();
        account = address(UniversalAccountFactory(factory).initialImplementation());
        console.log("FrameHelper            ", frameHelper);
        console.log("UniversalAccountFactory", factory);
        console.log("LeanAccount            ", account);
    }
}

/// Deploys or reuses the Frame helper and factory. Its LeanAccount also serves as the EOA delegation target.
contract DeployFrames is FrameDeployment {
    function run() external returns (address account) {
        (, account,) = _deployFrames();
    }
}
