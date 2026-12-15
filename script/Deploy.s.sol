// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountFactory} from "../src/LeanAccountFactory.sol";
import {FrameCode} from "../src/frame/FrameCode.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

/// Deploys the dual ERC-4337 and Frames implementation, its factory, the shared Frame helper and the signer
/// verifiers. A rerun reuses existing deployments. Addresses match across chains with the same deterministic
/// deployer, build and constructor inputs.
///
///     forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY
///
/// ENTRY_POINT: the ERC-4337 EntryPoint of the accounts (default: v0.9).
///
/// LEAN_SPHINCS_FRAME_VERIFIER: proof verifier for Frames (default: native 0x81a3).
/// Deployment and ERC-4337 calls do not require the proof verifier to be active.
contract Deploy is DeterministicDeploy {
    address constant NATIVE_LEAN_SPHINCS_VERIFIER = address(0x81a3);
    address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

    function run() external returns (address account, address factory) {
        address entryPoint = vm.envOr("ENTRY_POINT", ENTRY_POINT_V09);
        require(entryPoint.code.length != 0, "no EntryPoint at this address");

        address frameVerifier = vm.envOr("LEAN_SPHINCS_FRAME_VERIFIER", NATIVE_LEAN_SPHINCS_VERIFIER);

        vm.startBroadcast();
        address leanSphincs = _create2(type(LeanSphincs).creationCode);
        address leanSphincsVerifier =
            _create2(abi.encodePacked(type(LeanSphincsVerifier).creationCode, abi.encode(leanSphincs, frameVerifier)));
        address ecdsaVerifier = _create2(type(EcdsaVerifier).creationCode);
        address frameHelper = _create2(FrameCode.FRAME_HELPER);
        account = _create2(abi.encodePacked(type(LeanAccount).creationCode, abi.encode(entryPoint, frameHelper)));
        factory = _create2(
            abi.encodePacked(
                type(LeanAccountFactory).creationCode, abi.encode(account, ecdsaVerifier, leanSphincsVerifier)
            )
        );
        vm.stopBroadcast();

        console.log("EntryPoint         ", entryPoint);
        console.log("LeanSphincs        ", leanSphincs);
        console.log("LeanSphincsVerifier", leanSphincsVerifier);
        console.log("EcdsaVerifier      ", ecdsaVerifier);
        console.log("FrameHelper        ", frameHelper);
        console.log("LeanAccount        ", account);
        console.log("LeanAccountFactory ", factory);
    }
}
