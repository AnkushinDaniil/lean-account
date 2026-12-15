// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {Boot4337} from "./boot/Boot4337.sol";
import {BootFrames} from "./boot/BootFrames.sol";
import {SignerValidation} from "./SignerValidation.sol";

/// @notice Initial proxy implementation. Every route ends at the same signer-preserving migrate().
contract Bootloader is Boot4337, BootFrames {
    address private immutable FACTORY = msg.sender;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant MIGRATE_TYPEHASH =
        keccak256("Migrate(address bootloader,address relayer,address implementation,bytes initData,uint256 deadline)");

    error NotCreatingProxy();
    error InvalidAuthorization();

    /// @dev Only the issuing factory can set the initial list, during proxy creation.
    function initializeBootloader(Signer[] calldata initial) external {
        require(msg.sender == FACTORY && address(this).code.length == 0, NotCreatingProxy());
        _replaceSigners(initial);
    }

    /// @notice Digest for a direct relay. The proxy address commits to the complete initial signer list.
    function migrationHash(address account, address relayer, address target, bytes calldata initData, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("Bootloader"), keccak256("1"), block.chainid, account));
        bytes32 message =
            keccak256(abi.encode(MIGRATE_TYPEHASH, IMPLEMENTATION, relayer, target, keccak256(initData), deadline));
        return MessageHashUtils.toTypedDataHash(domain, message);
    }

    /// @notice A named relayer can also finish a previously deployed proxy directly.
    function migrateSigned(
        address relayer,
        address target,
        bytes calldata initData,
        uint256 deadline,
        bytes calldata signatures
    ) external {
        require(msg.sender == FACTORY || msg.sender == relayer, InvalidAuthorization());
        require(block.timestamp <= deadline, InvalidAuthorization());
        bytes32 hash = migrationHash(address(this), relayer, target, initData, deadline);
        require(SignerValidation.validate(_signers(), signatures, hash) == 0, InvalidAuthorization());
        this.migrate(target, initData);
    }

    function _authorizeMigration() internal view override {
        require(msg.sender == address(this) || msg.sender == address(entryPoint), NotSelf());
        require(ERC1967Utils.getImplementation() == IMPLEMENTATION, NotPortableAccount());
        // The shared migration code increments this before setup can call out.
        require(updateNonce() == 0, AlreadyInitialized());
    }
}
