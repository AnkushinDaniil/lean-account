// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {LeanBunkerAccount} from "../../../src/LeanBunkerAccount.sol";
import {LeanBunkerFrameAccount} from "../../../src/frame/LeanBunkerFrameAccount.sol";
import {LeanBunkerAccountTest} from "../LeanBunkerAccount.t.sol";
import {LeanBunkerAccountFuzzTest} from "../LeanBunkerAccountFuzz.t.sol";
import {LeanBunkerAccountErc7562Test} from "../LeanBunkerAccountErc7562.t.sol";
import {LeanBunkerAccountGasTest} from "../LeanBunkerAccountGas.t.sol";

/// The tests of LeanBunkerAccount (test/bunker), unchanged, run against LeanBunkerFrameAccount: the real contract, with
/// its real helper (which no user operation reaches), behind the same factory and proxy. Everything ERC-4337 that
/// the contribution of LeanBunkerAccount promises, the combined implementation keeps.
///
/// Not repeated: test/bunker/LeanBunkerAccountVectors.t.sol and LeanBunkerAccountInvariant.t.sol build their own
/// LeanBunkerAccount in a `setUp` that cannot be overridden; the first checks the signatures of user operations,
/// which `_validateSignature` (inherited, unchanged) handles, and the second is repeated for both kinds of
/// transaction in Invariant.t.sol.
function _combined(IEntryPoint entryPoint) returns (LeanBunkerAccount) {
    return new LeanBunkerFrameAccount(entryPoint, address(0x81a1));
}

contract CombinedAccountTest is LeanBunkerAccountTest {
    function _newImpl() internal override returns (LeanBunkerAccount) {
        return _combined(IEntryPoint(address(ep)));
    }
}

contract CombinedAccountFuzzTest is LeanBunkerAccountFuzzTest {
    function _newImpl() internal override returns (LeanBunkerAccount) {
        return _combined(IEntryPoint(address(ep)));
    }
}

contract CombinedAccountErc7562Test is LeanBunkerAccountErc7562Test {
    function _newImpl() internal override returns (LeanBunkerAccount) {
        return _combined(IEntryPoint(address(ep)));
    }
}

contract CombinedAccountGasTest is LeanBunkerAccountGasTest {
    function _newImpl() internal override returns (LeanBunkerAccount) {
        return _combined(IEntryPoint(address(ep)));
    }
}
