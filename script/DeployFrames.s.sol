// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {FrameCode} from "../src/frame/FrameCode.sol";
import {LeanFrameOnlyAccount} from "../src/frame/LeanFrameOnlyAccount.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

/// Deploys or reuses the shared Frame helper and the blank Frames-only implementation for EOA delegation.
/// A standalone account instead takes a nonempty signer list and the deployed helper in its constructor.
contract DeployFrames is DeterministicDeploy {
    function run() external returns (address frameAccount) {
        vm.startBroadcast();
        address frameHelper = _create2(FrameCode.FRAME_HELPER);
        frameAccount = _create2(
            abi.encodePacked(
                type(LeanFrameOnlyAccount).creationCode, abi.encode(new LeanFrameOnlyAccount.Signer[](0), frameHelper)
            )
        );
        vm.stopBroadcast();
        console.log("FrameHelper", frameHelper);
        console.log("LeanFrameOnlyAccount", frameAccount);
    }
}
