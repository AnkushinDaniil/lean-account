// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "../interfaces/IVerifier.sol";
import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The leanSPHINCS adapter's runtime also commits to its EVM and native verifier addresses.
library DefaultVerifiers {
    IVerifier internal constant ECDSA = IVerifier(0x0DdB9b0137405910e5f69682EC0b275e73acbafc);
    IVerifier internal constant LEAN_SPHINCS = IVerifier(0x7866f1D939bCb0FD32e61762aE7f99090E32B5E0);
    address internal constant LEAN_SPHINCS_EVM = 0x7d958f195d9198f6C7baEd30e4b440Afa33aC80e;

    error UnexpectedVerifierCode(address verifier);

    /// @dev Optional wallet-side profiles. The factory has no dependency on either verifier.
    function hybridSigners(address owner, bytes18 seed, bytes18 root)
        internal
        view
        returns (Core.Signer[] memory list)
    {
        checkEcdsa();
        list = new Core.Signer[](2);
        list[0] = _checked(ECDSA, abi.encodePacked(owner));
        list[1] = _leanSphincs(seed, root);
    }

    function leanSphincsSigners(bytes18 seed, bytes18 root) internal view returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = _leanSphincs(seed, root);
    }

    function _leanSphincs(bytes18 seed, bytes18 root) private view returns (Core.Signer memory) {
        checkLeanSphincs();
        return _checked(LEAN_SPHINCS, abi.encodePacked(seed, root));
    }

    function _checked(IVerifier verifier, bytes memory key) private view returns (Core.Signer memory) {
        require(verifier.isKey(key), Core.InvalidKey(verifier, key));
        return Core.Signer(verifier, key);
    }

    function checkCode() internal view {
        checkEcdsa();
        checkLeanSphincs();
    }

    function checkEcdsa() internal view {
        _check(address(ECDSA), 0xa831efcacb8b429b94d4325f248a785f544c2384d344e73ee87f0825df5a9c95);
    }

    function checkLeanSphincs() internal view {
        _check(address(LEAN_SPHINCS), 0x3ab48a875a65b0bd24721b7d1c265a4173ca6860a37463d9fa6763f2eab19ff6);
        _check(LEAN_SPHINCS_EVM, 0x061b0b4ddc34ba1a629a8afbffa16f20217cd825bc654a5a2b5db5699b7b4a4a);
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
