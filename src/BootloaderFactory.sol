// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {Bootloader} from "./Bootloader.sol";
import {IPortableAccountCore as Core} from "./IPortableAccountCore.sol";

/// @notice Sole CREATE2 issuer. The ordered initial keys determine the address for this release.
/// @dev Anyone can deploy the inert proxy. The caller cannot select its code or authorize a migration.
contract BootloaderFactory {
    Bootloader public immutable bootloader = new Bootloader();

    event AccountCreated(address indexed account);

    function getAddress(Core.Signer[] calldata initial) public view returns (address) {
        return _predict(_initialization(initial));
    }

    function _predict(bytes memory init) private view returns (address) {
        bytes32 hash =
            keccak256(abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(address(bootloader), init)));
        return Create2.computeAddress(0, hash);
    }

    function create(Core.Signer[] calldata initial) external returns (address) {
        return _create(initial, false);
    }

    /// @notice Ordinary transaction from a named relayer. Never forward a signature into an existing wallet.
    function createAndMigrate(
        Core.Signer[] calldata initial,
        address target,
        bytes calldata initData,
        uint256 deadline,
        bytes calldata signatures
    ) external returns (address account) {
        account = _create(initial, true);
        Bootloader(payable(account)).migrateSigned(msg.sender, target, initData, deadline, signatures);
    }

    function _create(Core.Signer[] calldata initial, bool fresh) private returns (address account) {
        bytes memory init = _initialization(initial);
        account = _predict(init);
        if (account.code.length != 0) {
            require(!fresh, Core.AlreadyInitialized());
            return account;
        }
        account = address(new ERC1967Proxy{salt: 0}(address(bootloader), init));
        emit AccountCreated(account);
    }

    function _initialization(Core.Signer[] calldata initial) private view returns (bytes memory) {
        require(initial.length != 0, Core.NoSigners());
        for (uint256 i; i < initial.length; ++i) {
            Core.Signer calldata signer = initial[i];
            require(address(signer.verifier).code.length != 0, Core.NotAVerifier(signer.verifier));
            require(signer.key.length != 0, Core.InvalidKey(signer.verifier, signer.key));
            bytes32 keyHash = keccak256(signer.key);
            for (uint256 j; j < i; ++j) {
                require(
                    address(signer.verifier) != address(initial[j].verifier) || keyHash != keccak256(initial[j].key),
                    Core.DuplicateSigner(signer.verifier, signer.key)
                );
            }
        }
        return abi.encodeCall(Bootloader.initializeBootloader, (initial));
    }
}
