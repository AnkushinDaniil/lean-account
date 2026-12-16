// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {PortableAccountCore} from "./PortableAccountCore.sol";
import {SignerValidation} from "./SignerValidation.sol";

/// @notice Initial proxy implementation. Anyone can deliver the signers' one-time wallet installation.
contract Bootloader is PortableAccountCore {
    address private immutable FACTORY = msg.sender;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant MIGRATE_TYPEHASH =
        keccak256("Migrate(address bootloader,address implementation,bytes initData,uint256 deadline)");

    error NotCreatingProxy();
    error InvalidAuthorization();

    /// @dev Only the issuing factory can set the initial list, during proxy creation.
    function initializeBootloader(Signer[] calldata initial) external {
        require(msg.sender == FACTORY && address(this).code.length == 0, NotCreatingProxy());
        _replaceSigners(initial);
    }

    /// @notice The proxy address commits to the complete ordered signer list. Delivery is permissionless.
    function migrationHash(address account, address target, bytes calldata initData, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Bootloader"), keccak256("1"), block.chainid, account));
        bytes32 message = keccak256(abi.encode(MIGRATE_TYPEHASH, IMPLEMENTATION, target, keccak256(initData), deadline));
        return MessageHashUtils.toTypedDataHash(domain, message);
    }

    /// @notice The same authorization works at creation or on a previously deployed bootloader proxy.
    function migrateSigned(address target, bytes calldata initData, uint256 deadline, bytes calldata signatures)
        external
    {
        require(block.timestamp <= deadline, InvalidAuthorization());
        bytes32 hash = migrationHash(address(this), target, initData, deadline);
        require(SignerValidation.validate(_signers(), signatures, hash) == 0, InvalidAuthorization());
        // Setup sees the account itself as caller, regardless of who submitted the authorization.
        this.migrate(target, initData);
    }

    function _authorizeMigration() internal view override onlySelf {
        // The shared migration code increments this before setup can call out.
        require(updateNonce() == 0, AlreadyInitialized());
    }
}
