// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @dev A destination opts into receiving the application from this EntryPoint immediately after installation.
interface IExecution4337 {
    function supportsExecution4337(address caller, bytes4 selector) external view returns (bool);
}
