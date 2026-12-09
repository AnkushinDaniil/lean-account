// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ILeanSphincs, LeanAccount} from "./LeanAccount.sol";

/// @title LeanAccountFactory
/// @notice Deploys the LeanAccount of a leanSphincs public key, with CREATE2: one account per key, at an
///         address known before it is deployed. The EntryPoint and the verifier are those of the factory.
contract LeanAccountFactory {
    IEntryPoint public immutable entryPoint;
    ILeanSphincs public immutable verifier;

    event AccountCreated(address indexed account, bytes18 pkSeed, bytes18 pkRoot);

    /// @notice There is no code at the verifier's address.
    error NoVerifier();

    constructor(IEntryPoint entryPoint_, ILeanSphincs verifier_) {
        require(address(verifier_).code.length != 0, NoVerifier());
        entryPoint = entryPoint_;
        verifier = verifier_;
    }

    /// @notice The account of the key `pkSeed || pkRoot`, deployed if it is not yet. Anyone may call it: the
    ///         address fixes the key, the verifier and the EntryPoint.
    /// @dev    Returns the account when it exists, so the same `initCode` works before and after deployment.
    function createAccount(bytes18 pkSeed, bytes18 pkRoot) external returns (LeanAccount account) {
        address predicted = getAddress(pkSeed, pkRoot);
        if (predicted.code.length != 0) return LeanAccount(payable(predicted));
        account = new LeanAccount{salt: 0}(entryPoint, verifier, pkSeed, pkRoot);
        emit AccountCreated(address(account), pkSeed, pkRoot);
    }

    /// @notice The address of the account of the key `pkSeed || pkRoot`, deployed or not. Reverts on the key the
    ///         account refuses (a zero root), which has no account.
    function getAddress(bytes18 pkSeed, bytes18 pkRoot) public view returns (address) {
        require(pkRoot != 0, LeanAccount.ZeroRoot());
        bytes32 initCodeHash = keccak256(
            abi.encodePacked(type(LeanAccount).creationCode, abi.encode(entryPoint, verifier, pkSeed, pkRoot))
        );
        return
            address(
                uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), bytes32(0), initCodeHash))))
            );
    }
}
