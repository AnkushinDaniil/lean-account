// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console} from "forge-std/console.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {AccountBootloader} from "../src/AccountBootloader.sol";
import {IPortableAccountCore} from "../src/IPortableAccountCore.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {LeanAccountWith4337} from "../src/LeanAccountWith4337.sol";
import {CanonicalVerifiers} from "../src/verifiers/CanonicalVerifiers.sol";
import {EcdsaVerifier} from "../src/verifiers/EcdsaVerifier.sol";
import {LeanSphincsVerifier} from "../src/verifiers/LeanSphincsVerifier.sol";
import {DeterministicDeploy} from "./DeterministicDeploy.sol";

/// Deploys the canonical bootloader, LeanAccount and, where EntryPoint v0.9 exists, LeanAccountWith4337.
/// The verifiers deploy independently of the bootloader, which creates the shared Frame helper.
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
        bootloader = _create2(type(AccountBootloader).creationCode);
        AccountBootloader boot = AccountBootloader(payable(bootloader));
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

        LeanSphincsVerifier verifier = LeanSphincsVerifier(address(boot.leanSphincsVerifier()));
        console.log("AccountBootloader  ", bootloader);
        console.log("EntryPoint         ", entryPoint);
        console.log("LeanSphincs        ", address(verifier.leanSphincs()));
        console.log("LeanSphincsVerifier", address(verifier));
        console.log("EcdsaVerifier      ", address(boot.ecdsaVerifier()));
        console.log("FrameHelper        ", frameHelper);
        console.log("LeanAccount        ", account);
        if (accountWith4337 == address(0)) console.log("Skipped LeanAccountWith4337: no EntryPoint v0.9");
        else console.log("LeanAccountWith4337", accountWith4337);
    }
}
