// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Bootloader} from "../Bootloader.sol";
import {BootloaderFactory} from "../BootloaderFactory.sol";
import {IPortableAccountCore as Core} from "../IPortableAccountCore.sol";
import {IVerifier} from "../IVerifier.sol";
import {CanonicalVerifiers} from "../verifiers/CanonicalVerifiers.sol";

/// @notice Transport front end and optional compact encoding for the default credentials.
/// @dev Neither the adapter address nor the encoding used here enters the issuer's CREATE2 recipe.
abstract contract FactoryAdapter {
    BootloaderFactory public immutable factory;
    IVerifier public constant ecdsaVerifier = CanonicalVerifiers.ECDSA;
    IVerifier public constant leanSphincsVerifier = CanonicalVerifiers.LEAN_SPHINCS;

    constructor(BootloaderFactory issuer) {
        factory = issuer;
    }

    function bootloader() external view returns (Bootloader) {
        return factory.bootloader();
    }

    function hybridSigners(address owner, bytes18 seed, bytes18 root) public pure returns (Core.Signer[] memory list) {
        list = new Core.Signer[](2);
        list[0] = Core.Signer(ecdsaVerifier, abi.encodePacked(owner));
        list[1] = Core.Signer(leanSphincsVerifier, abi.encodePacked(seed, root));
    }

    function leanSphincsSigners(bytes18 seed, bytes18 root) external pure returns (Core.Signer[] memory list) {
        list = new Core.Signer[](1);
        list[0] = Core.Signer(leanSphincsVerifier, abi.encodePacked(seed, root));
    }

    function getAddress(address owner, bytes18 seed, bytes18 root) external view returns (address) {
        return getAddressForSigners(hybridSigners(owner, seed, root));
    }

    function getAddressForSigners(Core.Signer[] memory initial) public view returns (address) {
        _checkCanonicalKeys(initial);
        return factory.getAddress(initial);
    }

    function createAccount(address owner, bytes18 seed, bytes18 root) external returns (address) {
        return createAccountForSigners(hybridSigners(owner, seed, root));
    }

    function createAccountForSigners(Core.Signer[] memory initial) public returns (address) {
        _checkCaller();
        _checkCanonicalKeys(initial);
        return factory.create(initial);
    }

    function _checkCaller() internal view virtual;

    function _checkCanonicalKeys(Core.Signer[] memory initial) private view {
        for (uint256 i; i < initial.length; ++i) {
            IVerifier verifier = initial[i].verifier;
            if (address(verifier) == address(ecdsaVerifier)) CanonicalVerifiers.checkEcdsa();
            else if (address(verifier) == address(leanSphincsVerifier)) CanonicalVerifiers.checkLeanSphincs();
            else continue;
            require(verifier.isKey(initial[i].key), Core.InvalidKey(verifier, initial[i].key));
        }
    }
}
