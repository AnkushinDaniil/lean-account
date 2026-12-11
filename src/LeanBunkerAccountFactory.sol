// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {LeanBunkerAccount} from "./LeanBunkerAccount.sol";

/// @title LeanBunkerAccountFactory
/// @notice Deterministic (CREATE2) factory for Bunker Mode account proxies. Supports counterfactual
///         addresses and first-UserOp deployment via `initCode = factory ++ createAccount(...)`.
/// @dev The proxy's CREATE2 init code embeds the initial key list, so the address commits to the keys: a
///      third party can deploy the account early, but only with the same keys. Nothing here is privileged:
///      no admin, no upgrade authority. Deploy the factory itself through a deterministic deployer to
///      obtain the same factory address on every chain.
contract LeanBunkerAccountFactory {
    address public immutable ACCOUNT_IMPLEMENTATION;

    event AccountCreated(address indexed account, address indexed implementation);

    error ImplementationHasNoCode(address implementation);

    // forge-lint: disable-next-line(missing-zero-check)
    constructor(address accountImplementation) {
        if (accountImplementation.code.length == 0) revert ImplementationHasNoCode(accountImplementation);
        ACCOUNT_IMPLEMENTATION = accountImplementation;
    }

    /// @notice Deploy the account for `initialKeys`/`salt`, or return it if it already exists (idempotent, as
    ///         ERC-4337 expects of factories).
    function createAccount(address[] calldata initialKeys, bytes32 salt) external returns (address account) {
        account = getAddress(initialKeys, salt);
        if (account.code.length != 0) return account;
        account = address(new ERC1967Proxy{salt: salt}(ACCOUNT_IMPLEMENTATION, _initData(initialKeys)));
        // forge-lint: disable-next-line(reentrancy-events)
        emit AccountCreated(account, ACCOUNT_IMPLEMENTATION);
    }

    /// @notice Counterfactual address of the account for `initialKeys`/`salt`.
    function getAddress(address[] calldata initialKeys, bytes32 salt) public view returns (address) {
        return Create2.computeAddress(
            salt,
            keccak256(
                bytes.concat(
                    type(ERC1967Proxy).creationCode, abi.encode(ACCOUNT_IMPLEMENTATION, _initData(initialKeys))
                )
            )
        );
    }

    function _initData(address[] calldata initialKeys) private pure returns (bytes memory) {
        return abi.encodeCall(LeanBunkerAccount.initialize, (initialKeys));
    }
}
