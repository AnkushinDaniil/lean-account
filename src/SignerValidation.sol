// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "account-abstraction/core/Helpers.sol";
import {IPortableAccountCore} from "./IPortableAccountCore.sol";

library SignerValidation {
    /// @dev The signature contains a two-byte length followed by each signature, in signer order.
    function validate(IPortableAccountCore.Signer[] storage list, bytes calldata signatures, bytes32 userOpHash)
        internal
        view
        returns (uint256)
    {
        uint256 count = list.length;
        if (count == 0) return SIG_VALIDATION_FAILED;
        uint256 offset;
        for (uint256 i = 0; i < count; ++i) {
            if (signatures.length < offset + 2) return SIG_VALIDATION_FAILED;
            uint256 end = offset + 2 + uint16(bytes2(signatures[offset:offset + 2]));
            if (signatures.length < end) return SIG_VALIDATION_FAILED;
            IPortableAccountCore.Signer storage signer = list[i];
            if (!signer.verifier.verify(signer.key, userOpHash, signatures[offset + 2:end])) {
                return SIG_VALIDATION_FAILED;
            }
            offset = end;
        }
        return offset == signatures.length ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }
}
