// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanAccountFactory} from "../src/LeanAccountFactory.sol";
import {FrameCode} from "../src/frame/FrameCode.sol";
import {LeanFrameAccount} from "../src/frame/LeanFrameAccount.sol";

/// Deploys what frame transactions (EIP-8141) and EIP-7851 add to the accounts of script/Deploy.s.sol, for a chain
/// that has them: LeanSphincsProof, leanSphincs as a verifier of PROOF frames, and LeanFrameAccount, the code an
/// account upgrades to and an EOA delegates to. Both EIPs are drafts: this is for a devnet.
///
///     FACTORY=0x... forge script script/DeployFrames.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY
///
/// FACTORY: the LeanAccountFactory of the accounts (it names their EntryPoint and their two verifiers).
/// SECP256K1_VERIFIER: the protocol's ECDSA verifier for PROOF frames (default: 0x81a1, EIP-8141's provisional
/// address).
contract DeployFrames is Script {
    address constant SECP256K1_VERIFIER = address(0x81a1);

    function run() external returns (address frameAccount) {
        LeanAccountFactory factory = LeanAccountFactory(vm.envAddress("FACTORY"));
        IEntryPoint entryPoint = factory.implementation().entryPoint();

        vm.startBroadcast();
        address leanSphincsProof = _create2(FrameCode.LEAN_SPHINCS_PROOF);
        LeanFrameAccount.FrameVerifiers memory verifiers = LeanFrameAccount.FrameVerifiers({
            ecdsaVerifier: factory.ecdsaVerifier(),
            secp256k1Verifier: vm.envOr("SECP256K1_VERIFIER", SECP256K1_VERIFIER),
            leanSphincsVerifier: factory.leanSphincsVerifier(),
            leanSphincsProof: leanSphincsProof
        });
        frameAccount =
            _create2(abi.encodePacked(type(LeanFrameAccount).creationCode, abi.encode(entryPoint, verifiers)));
        vm.stopBroadcast();

        console.log("LeanSphincsProof", leanSphincsProof);
        console.log("LeanFrameAccount", frameAccount);
    }

    function _create2(bytes memory initCode) internal returns (address deployed) {
        deployed = vm.computeCreate2Address(0, keccak256(initCode), CREATE2_FACTORY);
        if (deployed.code.length != 0) return deployed;
        (bool ok,) = CREATE2_FACTORY.call(abi.encodePacked(bytes32(0), initCode));
        require(ok && deployed.code.length != 0, "deployment failed");
    }
}
