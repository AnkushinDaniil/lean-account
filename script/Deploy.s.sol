// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {IPortableAccountCore} from "../src/IPortableAccountCore.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {Factory4337} from "../src/factories/Factory4337.sol";
import {FactoryFrames} from "../src/factories/FactoryFrames.sol";
import {CanonicalVerifiers} from "../src/verifiers/CanonicalVerifiers.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

/// Deploys the shared bootloader and both transport factories, even on chains without EntryPoint v0.9.
/// Both LeanAccount targets use the bootloader's Frame helper. Only LeanAccountWith4337 needs EntryPoint.
/// Reruns reuse existing deployments. No Frame instructions are needed.
///
///     forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY
contract Deploy is DeterministicDeploy {
    /// Also callable on its own with --sig "deployVerifiers()".
    function deployVerifiers() public {
        vm.startBroadcast();
        address ecdsa = _create2(type(EcdsaVerifier).creationCode);
        address sphincs = _create2(type(LeanSphincs).creationCode);
        address adapter =
            _create2(abi.encodePacked(type(LeanSphincsVerifier).creationCode, abi.encode(sphincs, address(0x81a3))));
        vm.stopBroadcast();
        require(ecdsa == address(CanonicalVerifiers.ECDSA), "unexpected EcdsaVerifier address");
        require(sphincs == CanonicalVerifiers.LEAN_SPHINCS_EVM, "unexpected LeanSphincs address");
        require(adapter == address(CanonicalVerifiers.LEAN_SPHINCS), "unexpected LeanSphincsVerifier address");
        CanonicalVerifiers.checkCode();
    }

    function run() external returns (address bootloader, address account, address accountWith4337) {
        deployVerifiers();
        vm.startBroadcast();
        BootloaderFactory issuer = BootloaderFactory(_create2(type(BootloaderFactory).creationCode));
        Bootloader boot = issuer.bootloader();
        bootloader = address(boot);
        Factory4337 factory4337 =
            Factory4337(_create2(abi.encodePacked(type(Factory4337).creationCode, abi.encode(issuer))));
        address factoryFrames = _create2(abi.encodePacked(type(FactoryFrames).creationCode, abi.encode(issuer)));
        address frameHelper = boot.frameHelper();
        address entryPoint = address(boot.entryPoint());
        account = _create2(
            abi.encodePacked(
                type(LeanAccount).creationCode, abi.encode(new IPortableAccountCore.Signer[](0), frameHelper)
            )
        );
        if (entryPoint.code.length != 0) {
            accountWith4337 =
                _create2(abi.encodePacked(type(LeanAccountWith4337).creationCode, abi.encode(entryPoint, frameHelper)));
        }
        vm.stopBroadcast();

        LeanSphincsVerifier verifier = LeanSphincsVerifier(address(factory4337.leanSphincsVerifier()));
        console.log("BootloaderFactory  ", address(issuer));
        console.log("Bootloader         ", bootloader);
        console.log("Factory4337        ", address(factory4337));
        console.log("FactoryFrames      ", factoryFrames);
        console.log("EntryPoint         ", entryPoint);
        console.log("LeanSphincs        ", address(verifier.leanSphincs()));
        console.log("LeanSphincsVerifier", address(verifier));
        console.log("EcdsaVerifier      ", address(factory4337.ecdsaVerifier()));
        console.log("FrameHelper        ", frameHelper);
        console.log("LeanAccount        ", account);
        if (accountWith4337 == address(0)) console.log("Skipped LeanAccountWith4337: no EntryPoint v0.9");
        else console.log("LeanAccountWith4337", accountWith4337);
    }
}
