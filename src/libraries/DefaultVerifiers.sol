// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "../interfaces/IVerifier.sol";
import {IPortableAccountCore as Core} from "../interfaces/IPortableAccountCore.sol";

/// @dev Zero-salt CREATE2 deployments from script/Deploy.s.sol. These are EVM contracts.
///      The leanSPHINCS adapter's runtime also commits to its EVM and native verifier addresses.
library DefaultVerifiers {
    IVerifier internal constant ECDSA = IVerifier(0x23e5Ad19B7b2055D7e4c8E30cf84364C5cf1914E);
    IVerifier internal constant LEAN_SPHINCS = IVerifier(0x14108D0C9aFbce4767a9d86702165e3f268Fe407);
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
        _check(address(ECDSA), 0xcb2bec837b5ac7f7d914a1fb008eeb01db811d32db0f78a57c90f07b5794f66b);
    }

    function checkLeanSphincs() internal view {
        _check(address(LEAN_SPHINCS), 0x7e3e2e2617c923b06be5b47c2484165eb5804ea193f56d08447de094f8e83bc4);
        _check(LEAN_SPHINCS_EVM, 0x061b0b4ddc34ba1a629a8afbffa16f20217cd825bc654a5a2b5db5699b7b4a4a);
    }

    function _check(address verifier, bytes32 expected) private view {
        require(verifier.codehash == expected, UnexpectedVerifierCode(verifier));
    }
}
