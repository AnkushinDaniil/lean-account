// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IVerifier} from "../IVerifier.sol";
import {IFrameVerifier} from "../frame/IFrameVerifier.sol";

/// The verifier of leanSphincs (lib/lean-sphincs/evm/src/LeanSphincs.sol). `P` and `root` are the halves of the 36-byte public key,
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
/// @dev    It puts the key and the hash in the words that upstream's verifier takes, and asks it: that contract
///         answers false to anything that is not a signature.
contract LeanSphincsVerifier is IVerifier, IFrameVerifier {
    ILeanSphincs public immutable leanSphincs;
    /// @notice The proof frame verifier for the same leanSPHINCS parameters and key encoding.
    address public immutable frameVerifier;

    /// @notice There is no code at the address of the leanSphincs verifier.
    error NoLeanSphincs();
    /// @notice A proof frame verifier address is required.
    error NoFrameVerifier();

    constructor(ILeanSphincs leanSphincs_, address frameVerifier_) {
        require(address(leanSphincs_).code.length != 0, NoLeanSphincs());
        // A protocol verifier can have no EVM bytecode.
        require(frameVerifier_ != address(0), NoFrameVerifier());
        leanSphincs = leanSphincs_;
        frameVerifier = frameVerifier_;
    }

    /// @dev A zero root is not a key: it is an argument left unset.
    function isKey(bytes calldata key) public pure returns (bool) {
        return key.length == 36 && bytes18(key[18:]) != 0;
    }

    /// @dev A `bytes18` widens to a word with zeros after it, which is how the verifier takes the two halves of
    ///      the key; the bytes 32 to 35 of the message are the zeros of `m1`.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (!isKey(key)) return 0xffffffff;
        if (!leanSphincs.verify(bytes18(key[:18]), bytes18(key[18:]), hash, 0, signature)) return 0xffffffff;
        return this.verify.selector;
    }

    function frameClaim(bytes calldata key) external view returns (address, bytes32) {
        if (!isKey(key)) return (address(0), bytes32(0));
        return (frameVerifier, keccak256(key));
    }
}
