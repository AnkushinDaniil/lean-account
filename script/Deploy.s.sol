// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ILeanSphincs} from "../src/LeanAccount.sol";
import {LeanAccountFactory} from "../src/LeanAccountFactory.sol";

/// Deploys the leanSphincs verifier, then the account factory, each with CREATE2 from the deterministic deployer
/// (0x4e59b44847b379578588920cA78FbF26c0B4956C) and a zero salt: the same addresses on every chain, and a second
/// run deploys nothing.
///
///     forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY
///
/// ENTRY_POINT: the EntryPoint of the accounts (default: v0.9).
contract Deploy is Script {
    address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

    function run() external returns (address verifier, address factory) {
        address entryPoint = vm.envOr("ENTRY_POINT", ENTRY_POINT_V09);
        require(entryPoint.code.length != 0, "no EntryPoint at this address");

        vm.startBroadcast();
        // the verifier's compiled code, not an import: see foundry.toml
        verifier = _create2(vm.getCode("LeanSphincs.sol:LeanSphincs"));
        factory = _create2(
            abi.encodePacked(
                type(LeanAccountFactory).creationCode, abi.encode(IEntryPoint(entryPoint), ILeanSphincs(verifier))
            )
        );
        vm.stopBroadcast();

        console.log("EntryPoint        ", entryPoint);
        console.log("LeanSphincs       ", verifier);
        console.log("LeanAccountFactory", factory);
    }

    function _create2(bytes memory initCode) internal returns (address deployed) {
        deployed = vm.computeCreate2Address(0, keccak256(initCode), CREATE2_FACTORY);
        if (deployed.code.length != 0) return deployed;
        (bool ok,) = CREATE2_FACTORY.call(abi.encodePacked(bytes32(0), initCode));
        require(ok && deployed.code.length != 0, "deployment failed");
    }
}
