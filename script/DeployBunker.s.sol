// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {LeanBunkerAccount} from "../src/LeanBunkerAccount.sol";
import {LeanBunkerAccountFactory} from "../src/LeanBunkerAccountFactory.sol";

/// Deploys LeanBunkerAccount and its factory, each with CREATE2 from the deterministic deployer
/// (0x4e59b44847b379578588920cA78FbF26c0B4956C) and a zero salt: the same addresses on every chain, and a second run
/// deploys nothing. The factory makes proxies to the implementation it is given: it does not deploy its own.
///
///     forge script script/DeployBunker.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY
///
/// ENTRY_POINT: the ERC-4337 EntryPoint of the accounts (default: v0.9). It is an immutable of the implementation:
/// another EntryPoint, other addresses.
///
/// Trusted, not checked: an ENTRY_POINT other than the default must be a compatible, trusted EntryPoint (only its code
/// is checked to exist); the deterministic deployer must be at that address and behave as on mainnet; the same
/// addresses on two chains need the same init code, the same ENTRY_POINT and the same deployer behaviour.
///
/// Nothing here is privileged (no owner, no admin, no upgrade authority), and nothing here is audited.
contract DeployBunker is Script {
    address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

    function run() external returns (address account, address factory) {
        address entryPoint = vm.envOr("ENTRY_POINT", ENTRY_POINT_V09);
        require(entryPoint.code.length != 0, "no EntryPoint at this address");

        vm.startBroadcast();
        account = _create2(abi.encodePacked(type(LeanBunkerAccount).creationCode, abi.encode(entryPoint)));
        factory = _create2(abi.encodePacked(type(LeanBunkerAccountFactory).creationCode, abi.encode(account)));
        vm.stopBroadcast();

        console.log("EntryPoint              ", entryPoint);
        console.log("LeanBunkerAccount       ", account);
        console.log("LeanBunkerAccountFactory", factory);
    }

    function _create2(bytes memory initCode) internal returns (address deployed) {
        deployed = vm.computeCreate2Address(0, keccak256(initCode), CREATE2_FACTORY);
        if (deployed.code.length != 0) return deployed;
        (bool ok,) = CREATE2_FACTORY.call(abi.encodePacked(bytes32(0), initCode));
        require(ok && deployed.code.length != 0, "deployment failed");
    }
}
