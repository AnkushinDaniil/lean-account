// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {IPortableAccountCore} from "../src/IPortableAccountCore.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {FrameCode} from "../src/frame/FrameCode.sol";
import {CanonicalVerifiers} from "../src/verifiers/CanonicalVerifiers.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

address constant ENTRY_POINT_V09 = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

/// Deploys the issuer, bootloader and wallet implementations. Only LeanAccountWith4337 needs EntryPoint.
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
        bootloader = address(issuer.bootloader());
        address frameHelper = _create2(FrameCode.FRAME_HELPER);
        account = _create2(
            abi.encodePacked(
                type(LeanAccount).creationCode, abi.encode(new IPortableAccountCore.Signer[](0), frameHelper)
            )
        );
        if (ENTRY_POINT_V09.code.length != 0) {
            accountWith4337 = _create2(
                abi.encodePacked(type(LeanAccountWith4337).creationCode, abi.encode(ENTRY_POINT_V09, frameHelper))
            );
        }
        vm.stopBroadcast();

        console.log("BootloaderFactory  ", address(issuer));
        console.log("Bootloader         ", bootloader);
        console.log("EntryPoint         ", ENTRY_POINT_V09);
        console.log("LeanSphincs        ", CanonicalVerifiers.LEAN_SPHINCS_EVM);
        console.log("LeanSphincsVerifier", address(CanonicalVerifiers.LEAN_SPHINCS));
        console.log("EcdsaVerifier      ", address(CanonicalVerifiers.ECDSA));
        console.log("FrameHelper        ", frameHelper);
        console.log("LeanAccount        ", account);
        if (accountWith4337 == address(0)) console.log("Skipped LeanAccountWith4337: no EntryPoint v0.9");
        else console.log("LeanAccountWith4337", accountWith4337);
    }
}
