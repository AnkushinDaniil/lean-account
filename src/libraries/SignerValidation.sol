// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IPortableAccountCore} from "../interfaces/IPortableAccountCore.sol";

library SignerValidation {
    /// @dev Each proof has a two-byte length, in signer order. Zero means success, one means failure.
    function validate(IPortableAccountCore.Signer[] memory list, bytes calldata signatures, bytes32 hash)
        internal
        view
        returns (uint256)
    {
        if (list.length == 0) return 1;
        uint256 offset;
        for (uint256 i; i < list.length; ++i) {
            if (signatures.length < offset + 2) return 1;
            uint256 end = offset + 2 + uint16(bytes2(signatures[offset:offset + 2]));
            if (signatures.length < end || !verify(list[i], hash, signatures[offset + 2:end])) return 1;
            offset = end;
        }
        return offset == signatures.length ? 0 : 1;
    }

    /// @dev Accept only the ABI-encoded ERC-7913 magic value. A revert or malformed response fails validation.
    function verify(IPortableAccountCore.Signer memory signer, bytes32 hash, bytes memory proof)
        internal
        view
        returns (bool)
    {
        if (signer.key.length == 0) return false;
        (bool ok, bytes memory result) = address(signer.verifier)
            .staticcall(abi.encodeCall(IERC7913SignatureVerifier.verify, (signer.key, hash, proof)));
        return ok && result.length == 32
            && abi.decode(result, (bytes32)) == bytes32(IERC7913SignatureVerifier.verify.selector);
    }
}
