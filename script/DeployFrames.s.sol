// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {FrameCode} from "../src/frame/FrameCode.sol";
import {LeanFrameOnlyAccount} from "../src/frame/LeanFrameOnlyAccount.sol";

/// Deploys the shared helper and the Frames-only implementation for EOA delegation. For a standalone account,
/// pass a nonempty signer list and the deployed helper into the constructor. A native deployment frame can
/// use a generic CREATE2 deployer to install this standalone account at the transaction's sender address.
contract DeployFrames is Script {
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

    function _create2(bytes memory initCode) internal returns (address deployed) {
        deployed = vm.computeCreate2Address(0, keccak256(initCode), CREATE2_FACTORY);
        if (deployed.code.length != 0) return deployed;
        (bool ok,) = CREATE2_FACTORY.call(abi.encodePacked(bytes32(0), initCode));
        require(ok && deployed.code.length != 0, "deployment failed");
    }
}
