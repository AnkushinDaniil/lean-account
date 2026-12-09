// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IVerifier} from "../IVerifier.sol";

/// @title EcdsaVerifier
/// @notice ECDSA over secp256k1, Ethereum's. The key is an address, 20 bytes; the signature is `r || s || v`, 65
///         bytes, of the hash itself (no prefix), with `s` in the lower half of the curve order.
/// @dev    In a frame transaction the signature is proved by the protocol's own verifier, `SECP256K1_VERIFIER` of
///         EIP-8141, whose key is the address in a word and whose proof is `v || r || s`, v being 0 or 1.
contract EcdsaVerifier is IVerifier {
    /// @notice `SECP256K1_VERIFIER` of EIP-8141 on this chain (`0x81a1` in the EIP, a provisional assignment).
    address public immutable secp256k1Verifier;

    constructor(address secp256k1Verifier_) {
        secp256k1Verifier = secp256k1Verifier_;
    }

    function isKey(bytes calldata key) external pure returns (bool) {
        // forge-lint: disable-next-line(unsafe-typecast): the key is 20 bytes
        return key.length == 20 && bytes20(key) != 0;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external pure returns (bool) {
        if (key.length != 20) return false;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(hash, signature);
        // forge-lint: disable-next-line(unsafe-typecast): the key is 20 bytes
        return err == ECDSA.RecoverError.NoError && recovered == address(bytes20(key));
    }

    function frameClaim(bytes calldata key) external view returns (address, bytes32) {
        if (key.length != 20) return (address(0), 0);
        // forge-lint: disable-next-line(unsafe-typecast): the key is 20 bytes
        return (secp256k1Verifier, bytes32(uint256(uint160(bytes20(key)))));
    }
}
