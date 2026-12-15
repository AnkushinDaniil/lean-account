// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "../IVerifier.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The leanSPHINCS adapter's runtime also commits to its EVM and native verifier addresses.
library CanonicalVerifiers {
    IVerifier internal constant ECDSA = IVerifier(0x4389599630CbCE4f4Dc08D5C7a750F8ce663DEdb);
    IVerifier internal constant LEAN_SPHINCS = IVerifier(0xc4f039FEF2b4cc8Efc258f15e9B1A83FecB5C6fd);
    address internal constant LEAN_SPHINCS_EVM = 0x7d958f195d9198f6C7baEd30e4b440Afa33aC80e;

    error UnexpectedVerifierCode(address verifier);

    function checkCode() internal view {
        checkEcdsa();
        checkLeanSphincs();
    }

    function checkEcdsa() internal view {
        _check(address(ECDSA), 0x45d353de1c5be7346986580b475dd5680cc81c18a428741e4185bc8769cdf7ff);
    }

    function checkLeanSphincs() internal view {
        _check(address(LEAN_SPHINCS), 0x477c17f6f774f3e05c542554752f83a2100a9579a9bd825d52e45d58417e5701);
        _check(LEAN_SPHINCS_EVM, 0x061b0b4ddc34ba1a629a8afbffa16f20217cd825bc654a5a2b5db5699b7b4a4a);
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
