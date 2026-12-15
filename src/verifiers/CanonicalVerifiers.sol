// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "../IVerifier.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The leanSPHINCS adapter's runtime also commits to its EVM and native verifier addresses.
library CanonicalVerifiers {
    IVerifier internal constant ECDSA = IVerifier(0xEaD2167C01386A9C3db53222BD5E4D664E3a0f11);
    IVerifier internal constant LEAN_SPHINCS = IVerifier(0xe170a9646D22D2dAa44b42B15a00ae02a22593a4);
    address internal constant LEAN_SPHINCS_EVM = 0x7d958f195d9198f6C7baEd30e4b440Afa33aC80e;

    error UnexpectedVerifierCode(address verifier);

    /// @dev Check once at deployment, including when reusing an existing deployment.
    function checkCode() internal view {
        _check(address(ECDSA), 0xd438ffc4642f1209f3a1b1db5461a952a8a88603342de1f516be2eba51d9c5bf);
        _check(address(LEAN_SPHINCS), 0x0aa9d9d06e69655d051b02eb983f64f0988cc40fe6b4c207eb6985dca1c05f26);
        _check(LEAN_SPHINCS_EVM, 0x061b0b4ddc34ba1a629a8afbffa16f20217cd825bc654a5a2b5db5699b7b4a4a);
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
