// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "../IVerifier.sol";

/// The verifier of leanSphincs (src/LeanSphincs.sol). `P` and `root` are the halves of the 36-byte public key,
/// 18 bytes each at the start of their words; the message is 36 bytes, `m0` then the first 4 bytes of `m1`.
interface ILeanSphincs {
    function verify(bytes32 P, bytes32 root, bytes32 m0, bytes32 m1, bytes calldata sig) external pure returns (bool);
}

/// @title LeanSphincsVerifier
/// @notice leanSphincs. The key is the public key, 36 bytes: the public seed `P` then the root, 18 bytes each.
///         The signature is 5,646 bytes, of the 36-byte message
///
///             hash || 0x00000000
///
/// @dev    It puts the key and the hash in the words that src/LeanSphincs.sol takes, and asks it: that contract
///         is upstream's file, unchanged, and answers false to anything that is not a signature.
///
///         In a frame transaction the signature is proved by `proofVerifier` (yul/LeanSphincsProof.yul, the same
///         code as a verifier of PROOF frames), whose key is the Keccak-256 of the public key and whose proof is
///         the public key, then the signature.
contract LeanSphincsVerifier is IVerifier {
    ILeanSphincs public immutable leanSphincs;
    /// @notice The verifier of leanSphincs in PROOF frames (EIP-8141).
    address public immutable proofVerifier;

    /// @notice There is no code at the address of one of the two verifiers.
    error NoCode(address at);

    constructor(ILeanSphincs leanSphincs_, address proofVerifier_) {
        require(address(leanSphincs_).code.length != 0, NoCode(address(leanSphincs_)));
        require(proofVerifier_.code.length != 0, NoCode(proofVerifier_));
        leanSphincs = leanSphincs_;
        proofVerifier = proofVerifier_;
    }

    /// @dev A zero root is not a key: it is an argument left unset.
    function isKey(bytes calldata key) external pure returns (bool) {
        return key.length == 36 && bytes18(key[18:]) != 0;
    }

    /// @dev A `bytes18` widens to a word with zeros after it, which is how src/LeanSphincs.sol takes the two
    ///      halves of the key; the bytes 32 to 35 of the message are the zeros of `m1`.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bool) {
        if (key.length != 36) return false;
        return leanSphincs.verify(bytes18(key[:18]), bytes18(key[18:]), hash, 0, signature);
    }

    function frameClaim(bytes calldata key) external view returns (address, bytes32) {
        if (key.length != 36) return (address(0), 0);
        return (proofVerifier, keccak256(key));
    }
}
