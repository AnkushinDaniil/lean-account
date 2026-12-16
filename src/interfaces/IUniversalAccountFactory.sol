// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "./IPortableAccountCore.sol";

/// @notice Derives the factory proxy address committed to the ordered initial signers.
interface IUniversalAccountFactory {
    function getAddress(IPortableAccountCore.Signer[] calldata initial) external view returns (address);
}
