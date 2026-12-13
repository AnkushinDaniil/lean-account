// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";

abstract contract DeterministicDeploy is Script {
    /// @dev Reuse or deploy the given init code with zero salt through the shared CREATE2 deployer.
    function _create2(bytes memory initCode) internal returns (address deployed) {
        deployed = vm.computeCreate2Address(0, keccak256(initCode), CREATE2_FACTORY);
        if (deployed.code.length != 0) return deployed;
        (bool ok,) = CREATE2_FACTORY.call(abi.encodePacked(bytes32(0), initCode));
        require(ok && deployed.code.length != 0, "deployment failed");
    }
}
