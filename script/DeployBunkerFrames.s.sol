// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanBunkerAccountFactory} from "../src/LeanBunkerAccountFactory.sol";
import {LeanBunkerFrameAccount} from "../src/frame/LeanBunkerFrameAccount.sol";

/// Deploys LeanBunkerFrameAccount, the Bunker account that also validates frame transactions (EIP-8141), and a
/// LeanBunkerAccountFactory for it, each with CREATE2 from the deterministic deployer
/// (0x4e59b44847b379578588920cA78FbF26c0B4956C) and a zero salt: the same addresses on every chain with the same
/// arguments, and a second run deploys nothing. The factory is the contract of script/DeployBunker.s.sol, given this
/// implementation: it makes accounts that have both kinds of transaction from the start. Existing accounts of
/// LeanBunkerAccount upgrade to the implementation (`upgradeToAndCall`, from the account) and keep everything.
/// EIP-8141 is a draft: this is for a devnet.
///
///     forge script script/DeployBunkerFrames.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY
///
/// ENTRY_POINT: the ERC-4337 EntryPoint of the accounts (default: v0.9). It is an immutable of the implementation.
/// SECP256K1_VERIFIER: the protocol's ECDSA verifier for PROOF frames (default: 0x81a1, EIP-8141's provisional address
/// at ethereum/EIPs 7dbd3287). It is an immutable of the implementation, and a trust assumption of the deployment: the
/// account accepts the claims of that address, and a protocol verifier has no code that could be checked. Use the
/// address of the revision of EIP-8141 the chain implements; with another, signatures are not accepted or, if the
/// address belongs to something else, accepted wrongly.
///
/// Trusted, not checked: the verifier address; an ENTRY_POINT other than the default must be a compatible, trusted
/// EntryPoint (only its code is checked to exist); the deterministic deployer must be at that address and behave as
/// on mainnet; the same addresses on two chains need the same init code, arguments and deployer behaviour. The
/// implementation deploys its helper (yul/BunkerFrameHelper.yul) with CREATE: its address follows from the
/// implementation's.
///
/// Nothing here is privileged (no owner, no admin, no upgrade authority), and nothing here is audited.
contract DeployBunkerFrames is Script {
    address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
    address constant SECP256K1_VERIFIER = address(0x81a1);

    function run() external returns (address account, address factory) {
        address entryPoint = vm.envOr("ENTRY_POINT", ENTRY_POINT_V09);
        address verifier = vm.envOr("SECP256K1_VERIFIER", SECP256K1_VERIFIER);
        require(entryPoint.code.length != 0, "no EntryPoint at this address");
        require(verifier != address(0), "no verifier");

        vm.startBroadcast();
        account = _create2(
            abi.encodePacked(type(LeanBunkerFrameAccount).creationCode, abi.encode(IEntryPoint(entryPoint), verifier))
        );
        factory = _create2(abi.encodePacked(type(LeanBunkerAccountFactory).creationCode, abi.encode(account)));
        vm.stopBroadcast();

        console.log("EntryPoint                  ", entryPoint);
        console.log("SECP256K1_VERIFIER          ", verifier);
        console.log("LeanBunkerFrameAccount      ", account);
        console.log("LeanBunkerAccountFactory    ", factory);
    }

    function _create2(bytes memory initCode) internal returns (address deployed) {
        deployed = vm.computeCreate2Address(0, keccak256(initCode), CREATE2_FACTORY);
        if (deployed.code.length != 0) return deployed;
        (bool ok,) = CREATE2_FACTORY.call(abi.encodePacked(bytes32(0), initCode));
        require(ok && deployed.code.length != 0, "deployment failed");
    }
}
