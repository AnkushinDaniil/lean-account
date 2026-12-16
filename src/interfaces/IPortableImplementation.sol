// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IPortableAccountCore} from "./IPortableAccountCore.sol";

/// @notice A migration destination checks that it can use the current keys and reports its layout.
///         Called on the implementation itself, never through an account proxy.
interface IPortableImplementation {
    function checkSigners(IPortableAccountCore.Signer[] calldata current) external view returns (bytes32);
}
