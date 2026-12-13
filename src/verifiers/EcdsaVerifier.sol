// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IVerifier} from "../IVerifier.sol";
import {IFrameVerifier} from "../frame/IFrameVerifier.sol";

/// @title EcdsaVerifier
/// @notice ECDSA over secp256k1, Ethereum's. The key is an address, 20 bytes; the signature is `r || s || v`, 65
///         bytes, of the hash itself (no prefix), with `s` in the lower half of the curve order.
contract EcdsaVerifier is IVerifier, IFrameVerifier {
    /// @dev The protocol verifier address in the EIP-8141 draft.
    address private constant SECP256K1_FRAME_VERIFIER = address(0x81a1);

    function isKey(bytes calldata key) public pure returns (bool) {
        // forge-lint: disable-next-line(unsafe-typecast): the key is 20 bytes
        return key.length == 20 && bytes20(key) != 0;
    }

    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external pure returns (bool) {
        if (key.length != 20) return false;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(hash, signature);
        // forge-lint: disable-next-line(unsafe-typecast): the key is 20 bytes
        return err == ECDSA.RecoverError.NoError && recovered == address(bytes20(key));
    }

    function frameClaim(bytes calldata key) external pure returns (address, bytes32) {
        if (!isKey(key)) return (address(0), bytes32(0));
        // forge-lint: disable-next-line(unsafe-typecast): isKey checks that the key is 20 bytes
        return (SECP256K1_FRAME_VERIFIER, bytes32(uint256(uint160(bytes20(key)))));
    }
}
