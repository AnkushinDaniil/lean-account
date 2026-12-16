// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore} from "../IPortableAccountCore.sol";
import {Validation4337} from "../Validation4337.sol";

IEntryPoint constant ENTRY_POINT_V09 = IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);

/// @dev The first UserOperation authorizes exactly one migration, including any destination setup.
abstract contract Boot4337 is Validation4337, IAccount {
    IEntryPoint public constant entryPoint = ENTRY_POINT_V09;

    error NotEntryPoint();
    error MigrationRequired();

    function validateUserOp(PackedUserOperation calldata op, bytes32 hash, uint256 missingFunds)
        external
        returns (uint256 result)
    {
        require(msg.sender == address(entryPoint) && op.sender == address(this), NotEntryPoint());
        // An ordinary migration keeps custom setup atomic in execution. A signed validation
        // update installs the wallet first and leaves only the optional application in callData.
        require(
            bytes4(op.signature) == UPDATE_VERSION || bytes4(op.callData) == IPortableAccountCore.migrate.selector,
            MigrationRequired()
        );
        result = _validate4337(op, hash);
        if (missingFunds != 0) {
            (bool paid,) = payable(msg.sender).call{value: missingFunds}("");
            // EntryPoint checks the resulting deposit.
            (paid);
        }
    }
}
