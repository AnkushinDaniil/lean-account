// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IVerifier} from "../IVerifier.sol";

/// @title EcdsaVerifier
/// @notice ECDSA over secp256k1, Ethereum's. The key is an address, 20 bytes; the signature is `r || s || v`, 65
///         bytes, of the hash itself (no prefix), with `s` in the lower half of the curve order.
contract EcdsaVerifier is IVerifier {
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
}
