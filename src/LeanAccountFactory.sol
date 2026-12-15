// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {IVerifier} from "./IVerifier.sol";
import {LeanAccount} from "./LeanAccount.sol";
import {LeanFrameOnlyAccount} from "./frame/LeanFrameOnlyAccount.sol";

/// @title LeanAccountFactory
/// @notice Makes the LeanAccount of a list of signers: a proxy (ERC-1967) to `implementation`, at an address
///         known before it is made (CREATE2), one account per list. The default list is `hybridSigners`: an ECDSA
///         key, then a leanSphincs key. The account can later leave `implementation` for other code, by itself.
contract LeanAccountFactory {
    /// @notice The code of an account when it is made. Its EntryPoint is the accounts'.
    LeanAccount public immutable implementation;
    IVerifier public immutable ecdsaVerifier;
    IVerifier public immutable leanSphincsVerifier;

    event AccountCreated(address indexed account);

    /// @notice There is no code at one of the addresses the factory is given.
    error NoCode(address at);

    constructor(LeanAccount implementation_, IVerifier ecdsaVerifier_, IVerifier leanSphincsVerifier_) {
        require(address(implementation_).code.length != 0, NoCode(address(implementation_)));
        require(address(ecdsaVerifier_).code.length != 0, NoCode(address(ecdsaVerifier_)));
        require(address(leanSphincsVerifier_).code.length != 0, NoCode(address(leanSphincsVerifier_)));
        implementation = implementation_;
        ecdsaVerifier = ecdsaVerifier_;
        leanSphincsVerifier = leanSphincsVerifier_;
    }

    /// @notice The default signers: the ECDSA key of `owner`, then the leanSphincs key `pkSeed || pkRoot`. A
    ///         user operation of their account carries both signatures.
    function hybridSigners(address owner, bytes18 pkSeed, bytes18 pkRoot)
        external
        view
        returns (LeanFrameOnlyAccount.Signer[] memory signers)
    {
        signers = new LeanFrameOnlyAccount.Signer[](2);
        signers[0] = LeanFrameOnlyAccount.Signer({verifier: ecdsaVerifier, key: abi.encodePacked(owner)});
        signers[1] = LeanFrameOnlyAccount.Signer({verifier: leanSphincsVerifier, key: abi.encodePacked(pkSeed, pkRoot)});
    }

    /// @notice The signers of an account without ECDSA: the leanSphincs key `pkSeed || pkRoot` alone.
    function leanSphincsSigners(bytes18 pkSeed, bytes18 pkRoot)
        external
        view
        returns (LeanFrameOnlyAccount.Signer[] memory signers)
    {
        signers = new LeanFrameOnlyAccount.Signer[](1);
        signers[0] = LeanFrameOnlyAccount.Signer({verifier: leanSphincsVerifier, key: abi.encodePacked(pkSeed, pkRoot)});
    }

    /// @notice The account of `signers`, made if it is not yet. Anyone may call it: the address fixes the
    ///         signers, in their order.
    /// @dev    Returns the account when it exists, so the same `initCode` works before and after deployment. Its
    ///         signers and its code may have changed since.
    function createAccount(LeanFrameOnlyAccount.Signer[] calldata signers) external returns (LeanAccount account) {
        bytes memory initialization = _init(signers);
        address predicted = _predict(initialization);
        if (predicted.code.length != 0) return LeanAccount(payable(predicted));
        // the proxy gives itself its signers as it is made
        account = LeanAccount(payable(address(new ERC1967Proxy{salt: 0}(address(implementation), initialization))));
        emit AccountCreated(address(account));
    }

    /// @notice The address of the account of `signers`, made or not. Reverts on a list no account can have
    ///         (LeanFrameOnlyAccount.checkSigners).
    function getAddress(LeanFrameOnlyAccount.Signer[] calldata signers) external view returns (address) {
        implementation.checkSigners(signers);
        return _predict(_init(signers));
    }

    function _init(LeanFrameOnlyAccount.Signer[] calldata signers) private pure returns (bytes memory) {
        return abi.encodeCall(LeanAccount.initialize4337, (signers));
    }

    function _predict(bytes memory initialization) private view returns (address) {
        bytes memory creationCode =
            abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(implementation), initialization));
        return Create2.computeAddress(0, keccak256(creationCode));
    }
}
