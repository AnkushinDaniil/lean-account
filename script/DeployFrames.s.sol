// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {FrameCode} from "../src/frame/FrameCode.sol";
import {IPortableAccountCore} from "../src/IPortableAccountCore.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

/// Deploys or reuses the shared Frame helper and the Frames-only migration and EOA delegation target.
/// A standalone account instead takes a nonempty signer list and the deployed helper in its constructor.
contract DeployFrames is DeterministicDeploy {
    function run() external returns (address frameAccount) {
        vm.startBroadcast();
        address frameHelper = _create2(FrameCode.FRAME_HELPER);
        frameAccount = _create2(
            abi.encodePacked(
                type(LeanAccount).creationCode, abi.encode(new IPortableAccountCore.Signer[](0), frameHelper)
            )
        );
        vm.stopBroadcast();
        console.log("FrameHelper", frameHelper);
        console.log("LeanAccount", frameAccount);
    }
}
