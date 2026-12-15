// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TestPaymasterAcceptAll} from "account-abstraction/test/TestPaymasterAcceptAll.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {LeanFrameOnlyAccount} from "../src/frame/LeanFrameOnlyAccount.sol";
import {LeanAccount} from "../src/LeanAccount.sol";
import {Setup} from "./utils/Setup.sol";
import {LeanSphincsSigner} from "./utils/LeanSphincsSigner.sol";

contract SponsoredSetupTest is Setup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    TestPaymasterAcceptAll paymaster;

    function setUp() public override {
        super.setUp();
        vm.setEvmVersion("prague");
        paymaster = new TestPaymasterAcceptAll(entryPoint);
        paymaster.deposit{value: 1 ether}();
    }

    function _sponsored(LeanFrameOnlyAccount.Signer[] memory signers, bytes memory authorization, bytes memory callData)
        internal
        view
        returns (PackedUserOperation memory op, bytes32 digest)
    {
        bytes memory init = abi.encodeCall(implementation.initializeSponsored4337, (signers, authorization));
        // Compute the UserOp hash before delegation. EntryPoint v0.9 substitutes the delegate for the marker.
        op = _op(alice, abi.encodePacked(address(implementation), init), callData);
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(100_000), uint128(0));
        digest = entryPoint.getUserOpHash(op);
        op.initCode = abi.encodePacked(bytes20(hex"7702"), init);
    }

    function _setupProof(LeanFrameOnlyAccount.Signer[] memory signers) internal view returns (bytes memory) {
        return _ecdsa(aliceKey, implementation.sponsoredSetupHash(alice, signers));
    }

    function test_sponsorPaysForDelegationSetupAndFirstAction() public {
        LeanSphincsSigner.Key memory key = _key("new PQ key");
        LeanFrameOnlyAccount.Signer[] memory signers = factory.leanSphincsSigners(key.pkSeed, key.pkRoot);
        bytes memory callData =
            abi.encodeCall(BaseAccount.execute, (address(counter), 0, abi.encodeCall(counter.increment, ())));
        bytes memory authorization = _setupProof(signers);
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signers, authorization, callData);
        op.signature = _pack(key.sign(digest, 0));
        assertEq(alice.balance, 0);
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _handle(op);

        assertEq(counter.count(), 1);
        assertEq(alice.balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
        assertEq(alice.code, abi.encodePacked(hex"ef0100", address(implementation)));
        _assertSigners(LeanAccount(payable(alice)), signers);

        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(LeanFrameOnlyAccount.AlreadyInitialized.selector);
        LeanAccount(payable(alice)).initializeSponsored4337(signers, authorization);
    }

    function test_sponsorCannotReplaceTheSignerList() public {
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        bytes memory authorization = _setupProof(signers);
        (address other, uint256 otherKey) = makeAddrAndKey("other");
        signers[0].key = abi.encodePacked(other);
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signers, authorization, "");
        op.signature = _pack(_ecdsa(otherKey, digest));
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA13 EIP7702 sender init failed",
                abi.encodeWithSelector(LeanAccount.InvalidProof.selector)
            )
        );
        _handle(op);
        assertEq(LeanAccount(payable(alice)).signers().length, 0);
    }

    function test_firstUserOperationMustProveNewKeys() public {
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(makeAddr("new signer")));
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(signers, _setupProof(signers), "");
        op.signature = _pack(_ecdsa(aliceKey, digest));
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        _expectFailedOp("AA24 signature error");
        _handle(op);
        assertEq(LeanAccount(payable(alice)).signers().length, 0);
    }

    function test_sponsoredSetupRequiresSenderCreator() public {
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        bytes memory authorization = _setupProof(signers);
        vm.signAndAttachDelegation(address(implementation), aliceKey);
        vm.expectRevert(LeanAccount.NotInitializer.selector);
        LeanAccount(payable(alice)).initializeSponsored4337(signers, authorization);
    }

    function test_senderCreatorCannotInitializeAnEmptyProxy() public {
        LeanAccount proxy = LeanAccount(payable(address(new ERC1967Proxy(address(implementation), ""))));
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(alice));
        vm.prank(address(entryPoint.senderCreator()));
        vm.expectRevert(LeanAccount.NotInitializer.selector);
        proxy.initializeSponsored4337(signers, "");
    }

    function test_sponsoredSetupMatchesWalletTypedData() public view {
        LeanFrameOnlyAccount.Signer[] memory signers = new LeanFrameOnlyAccount.Signer[](1);
        signers[0] = _signer(ecdsaVerifier, abi.encodePacked(recipient));
        string memory typedData = string.concat(
            '{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},',
            '{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],',
            '"Signer":[{"name":"verifier","type":"address"},{"name":"key","type":"bytes"}],',
            '"Initialize4337":[{"name":"implementation","type":"address"},{"name":"signers","type":"Signer[]"}]},',
            '"primaryType":"Initialize4337","domain":{"name":"LeanAccount","version":"1","chainId":',
            vm.toString(block.chainid),
            ',"verifyingContract":"',
            vm.toString(alice),
            '"},"message":{"implementation":"',
            vm.toString(address(implementation)),
            '","signers":[{"verifier":"',
            vm.toString(address(ecdsaVerifier)),
            '","key":"',
            vm.toString(signers[0].key),
            '"}]}}'
        );
        assertEq(implementation.sponsoredSetupHash(alice, signers), vm.eip712HashTypedData(typedData));
    }

    function test_sponsoredSetupDomain() public {
        LeanFrameOnlyAccount.Signer[] memory signers = _hybridSigners(alice, _key("new PQ key"));
        bytes32 digest = implementation.sponsoredSetupHash(alice, signers);
        assertNotEq(digest, implementation.sponsoredSetupHash(recipient, signers));
        LeanAccount other = new LeanAccount(entryPoint, frameHelper);
        assertNotEq(digest, other.sponsoredSetupHash(alice, signers));
        vm.chainId(block.chainid + 1);
        assertNotEq(digest, implementation.sponsoredSetupHash(alice, signers));
    }
}
