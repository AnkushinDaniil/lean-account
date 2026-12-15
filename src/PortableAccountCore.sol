// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {IPortableAccountCore, IPortableImplementation, SIGNER_STORAGE} from "./IPortableAccountCore.sol";

abstract contract PortableAccountCore is IPortableAccountCore {
    address internal immutable IMPLEMENTATION = address(this);

    modifier onlySelf() {
        require(msg.sender == address(this), NotSelf());
        _;
    }

    function implementation() external view returns (address) {
        return IMPLEMENTATION;
    }

    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    function _signers() internal view returns (Signer[] storage) {
        return _layout().signers;
    }

    function _layout() private pure returns (Layout storage layout) {
        assembly ("memory-safe") {
            layout.slot := SIGNER_STORAGE
        }
    }

    function _requireUninitialized() internal view {
        require(address(this) != IMPLEMENTATION && _signers().length == 0, AlreadyInitialized());
    }

    function _replaceSigners(Signer[] memory list) internal {
        Layout storage layout = _layout();
        for (uint256 i; i < layout.signers.length; ++i) {
            Signer storage signer = layout.signers[i];
            emit SignerRemoved(signer.verifier, signer.key);
        }
        layout.signers = list;
        for (uint256 i; i < list.length; ++i) {
            emit SignerAdded(list[i].verifier, list[i].key);
        }
    }

    function _authorizeMigration() internal virtual;
    function _setSelfDelegate(address target) internal virtual;

    function _isDelegated() internal view returns (bool) {
        if (address(this).code.length != 23) return false;
        bytes32 hash = address(this).codehash;
        return hash == keccak256(abi.encodePacked(hex"ef0100", IMPLEMENTATION))
            || hash == keccak256(abi.encodePacked(hex"ef0101", IMPLEMENTATION));
    }

    /// @inheritdoc IPortableAccountCore
    function migrate(address target, bytes calldata initData) external {
        _authorizeMigration();
        bool delegated = _isDelegated();
        require(delegated || ERC1967Utils.getImplementation() == IMPLEMENTATION, NotPortableAccount());
        require(target.code.length != 0 && target.code[0] != 0xef, InvalidImplementation(target));

        Signer[] memory current = _signers();
        require(current.length != 0, NoSigners());
        try IPortableImplementation(target).checkSigners(current) returns (bytes32 slot) {
            require(slot == SIGNER_STORAGE, InvalidImplementation(target));
        } catch {
            revert InvalidImplementation(target);
        }

        // SETSELFDELEGATE takes effect at the end of the frame. Use the same setup order for proxies.
        if (initData.length != 0) {
            Address.functionDelegateCall(target, initData);
            require(keccak256(abi.encode(current)) == keccak256(abi.encode(_signers())), SignersChanged());
        }
        emit Migrated(target);
        if (delegated) _setSelfDelegate(target);
        else ERC1967Utils.upgradeToAndCall(target, "");
    }

    receive() external payable virtual {}
}
