// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IPortableAccountCore} from "../IPortableAccountCore.sol";
import {PortableAccountCore} from "../PortableAccountCore.sol";
import {SignerValidation} from "../SignerValidation.sol";

IEntryPoint constant ENTRY_POINT_V09 = IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);

/// @dev The first UserOperation authorizes exactly one migration, including any destination setup.
abstract contract Boot4337 is PortableAccountCore, IAccount {
    IEntryPoint public constant entryPoint = ENTRY_POINT_V09;

    error NotEntryPoint();
    error MigrationRequired();

    function validateUserOp(PackedUserOperation calldata op, bytes32 hash, uint256 missingFunds)
        external
        returns (uint256 result)
    {
        require(msg.sender == address(entryPoint) && op.sender == address(this), NotEntryPoint());
        require(bytes4(op.callData) == IPortableAccountCore.migrate.selector, MigrationRequired());
        result = SignerValidation.validate(_signers(), op.signature, hash);
        if (missingFunds != 0) {
            (bool paid,) = payable(msg.sender).call{value: missingFunds}("");
            // EntryPoint checks the resulting deposit.
            (paid);
        }
    }
}
