// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountFactory} from "../src/LeanAccountFactory.sol";
import {FrameCode} from "../src/frame/FrameCode.sol";
import {LeanFrameAccount} from "../src/frame/LeanFrameAccount.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";

/// Deploys leanSphincs (upstream's verifier, and the same code as a verifier of PROOF frames), the two verifiers of
/// the accounts, and two codes of accounts, each with its factory: LeanAccount, for ERC-4337, and
/// LeanFrameAccount, which also validates frame transactions (EIP-8141). Each is deployed with CREATE2 from the
/// deterministic deployer (0x4e59b44847b379578588920cA78FbF26c0B4956C) and a zero salt: the same addresses on every
/// chain, and a second run deploys nothing.
///
///     forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY
///
/// ENTRY_POINT: the ERC-4337 EntryPoint of the accounts (default: v0.9).
/// SECP256K1_VERIFIER: the protocol's ECDSA verifier for PROOF frames (default: 0x81a1, EIP-8141's provisional
/// address; it is only read in frame transactions).
contract Deploy is Script {
    address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
    address constant SECP256K1_VERIFIER = address(0x81a1);

    function run() external returns (address factory, address frameFactory) {
        address entryPoint = vm.envOr("ENTRY_POINT", ENTRY_POINT_V09);
        address secp256k1Verifier = vm.envOr("SECP256K1_VERIFIER", SECP256K1_VERIFIER);
        require(entryPoint.code.length != 0, "no EntryPoint at this address");

        vm.startBroadcast();
        // the compiled code of src/LeanSphincs.sol, not an import: see foundry.toml
        address leanSphincs = _create2(vm.getCode("LeanSphincs.sol:LeanSphincs"));
        address leanSphincsProof = _create2(FrameCode.LEAN_SPHINCS_PROOF);
        address leanSphincsVerifier = _create2(
            abi.encodePacked(type(LeanSphincsVerifier).creationCode, abi.encode(leanSphincs, leanSphincsProof))
        );
        address ecdsaVerifier =
            _create2(abi.encodePacked(type(EcdsaVerifier).creationCode, abi.encode(secp256k1Verifier)));
        address account = _create2(abi.encodePacked(type(LeanAccount).creationCode, abi.encode(entryPoint)));
        factory = _factory(account, ecdsaVerifier, leanSphincsVerifier);
        address frameAccount = _create2(abi.encodePacked(type(LeanFrameAccount).creationCode, abi.encode(entryPoint)));
        frameFactory = _factory(frameAccount, ecdsaVerifier, leanSphincsVerifier);
        vm.stopBroadcast();

        console.log("EntryPoint                    ", entryPoint);
        console.log("LeanSphincs                   ", leanSphincs);
        console.log("LeanSphincsProof              ", leanSphincsProof);
        console.log("LeanSphincsVerifier           ", leanSphincsVerifier);
        console.log("EcdsaVerifier                 ", ecdsaVerifier);
        console.log("LeanAccount                   ", account);
        console.log("LeanAccountFactory            ", factory);
        console.log("LeanFrameAccount              ", frameAccount);
        console.log("LeanAccountFactory (frames)   ", frameFactory);
    }

    function _factory(address implementation, address ecdsaVerifier, address leanSphincsVerifier)
        internal
        returns (address)
    {
        return _create2(
            abi.encodePacked(
                type(LeanAccountFactory).creationCode, abi.encode(implementation, ecdsaVerifier, leanSphincsVerifier)
            )
        );
    }

    function _create2(bytes memory initCode) internal returns (address deployed) {
        deployed = vm.computeCreate2Address(0, keccak256(initCode), CREATE2_FACTORY);
        if (deployed.code.length != 0) return deployed;
        (bool ok,) = CREATE2_FACTORY.call(abi.encodePacked(bytes32(0), initCode));
        require(ok && deployed.code.length != 0, "deployment failed");
    }
}
