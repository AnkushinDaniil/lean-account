// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

import {LeanAccount} from "../../src/LeanAccount.sol";
import {LeanFrameOnlyAccount} from "../../src/frame/LeanFrameOnlyAccount.sol";
import {LeanSphincsSigner} from "../utils/LeanSphincsSigner.sol";
import {LeanAccountHarness} from "./FrameModel.sol";
import {FrameSetup} from "./FrameSetup.sol";

/// An EOA that delegates to the accounts' code (EIP-7702): to LeanAccount, for user operations, then to
/// LeanAccount, for frame transactions and to give up its ECDSA key (EIP-7851). The EOA is Alice's address
/// with the code of the contract put at it, which is what a delegation makes of an EOA as far as the code can
/// tell: it runs as the EOA, on the EOA's storage. The delegation itself, and its ECDSA-disabled form, are the
/// protocol's: the model records what SETSELFDELEGATE was asked for, and nothing here resolves a delegation.
contract DelegationTest is FrameSetup {
    using LeanSphincsSigner for LeanSphincsSigner.Key;

    /// keccak256(abi.encode(uint256(keccak256("leanaccount.storage.LeanAccount")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 constant LAYOUT_SLOT = 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00;

    /// Alice's EOA.
    LeanAccount account;
    /// Her ECDSA key as a signer's key, and as the key of a claim.
    bytes aliceBytes;
    bytes32 aliceWord;

    function setUp() public override {
        super.setUp();
        account = LeanAccount(payable(alice));
        aliceBytes = abi.encodePacked(alice);
        aliceWord = bytes32(uint256(uint160(alice)));
        vm.deal(alice, 10 ether);
    }

    // ------------------------------------------------------------------ helpers

    /// The EOA delegates to `code_`.
    function _delegate(address code_) internal {
        vm.etch(alice, code_.code);
    }

    /// The signers an EOA gives itself by default: its own ECDSA key, then a leanSphincs key.
    function _signersOf(LeanSphincsSigner.Key memory key) internal view returns (LeanFrameOnlyAccount.Signer[] memory) {
        return _hybridSigners(alice, key);
    }

    /// The EOA gives itself its signers: a transaction of its ECDSA key, to itself.
    function _initialize(LeanSphincsSigner.Key memory key) internal {
        LeanFrameOnlyAccount.Signer[] memory signers = _signersOf(key);
        vm.prank(alice, alice);
        account.initialize4337(signers);
    }

    /// The EOA with its signers, delegated to LeanAccount (with the model's answers).
    function _frameEoa(LeanSphincsSigner.Key memory key) internal {
        _delegate(address(frameCode));
        _initialize(key);
    }

    /// A frame transaction of the account, proved by its ECDSA key (when `ecdsa`) and by `key`, with its VERIFY
    /// frame run. Returns its signature hash.
    function _approved(bool ecdsa, LeanSphincsSigner.Key memory key) internal returns (bytes32 sigHash) {
        sigHash = _begin(alice);
        if (ecdsa) _proveEcdsa(aliceKey, 0, sigHash);
        _proveLeanSphincs(key, 0, sigHash);
        _verify(alice, APPROVE_EXECUTION_AND_PAYMENT);
    }

    /// A SENDER frame by which the account calls itself.
    function _self(bytes memory data) internal returns (bool ok) {
        return _senderFrame(alice, 0, data);
    }

    function _missing(uint256 signer, address verifier, bytes32 key) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(LeanFrameOnlyAccount.MissingClaim.selector, signer, verifier, key);
    }

    // ------------------------------------------------------------------ today: an EOA and user operations

    /// The EOA delegates to LeanAccount and gives itself its signers. It is from then on the account at its own
    /// address, and takes user operations.
    function test_anEoaDelegatesAndGivesItselfItsSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        LeanFrameOnlyAccount.Signer[] memory signers = _signersOf(key);
        _delegate(address(implementation));
        assertEq(account.signers().length, 0);

        vm.expectEmit(alice);
        emit LeanFrameOnlyAccount.SignerAdded(ecdsaVerifier, aliceBytes);
        vm.expectEmit(alice);
        emit LeanFrameOnlyAccount.SignerAdded(leanSphincsVerifier, _publicKey(key));
        vm.prank(alice, alice);
        account.initialize4337(signers);
        _assertSigners(account, signers);

        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    /// Nobody else gives an EOA its signers, and it takes them once.
    function test_initialize_ofAnEoaIsByTheEoaAlone() public {
        _delegate(address(implementation));
        LeanFrameOnlyAccount.Signer[] memory signers = _signersOf(_key("alice"));
        address[4] memory callers = [address(this), address(factory), address(entryPoint), FRAME_ENTRY_POINT];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanAccount.NotInitializer.selector);
            account.initialize4337(signers);
        }
        assertEq(account.signers().length, 0);

        _initialize(_key("alice"));
        vm.prank(alice, alice);
        vm.expectRevert(LeanFrameOnlyAccount.AlreadyInitialized.selector);
        account.initialize4337(signers);
    }

    /// A proxy takes its signers as it is made, and never after: one made without them stays without.
    function test_initialize_ofAProxyIsWhenItIsMade() public {
        LeanFrameOnlyAccount.Signer[] memory signers = _signersOf(_key("alice"));
        LeanAccount proxy = LeanAccount(payable(address(new ERC1967Proxy(address(implementation), ""))));
        vm.expectRevert(LeanAccount.NotInitializer.selector);
        proxy.initialize4337(signers);
        vm.prank(address(factory));
        vm.expectRevert(LeanAccount.NotInitializer.selector);
        proxy.initialize4337(signers);
        assertEq(proxy.signers().length, 0);

        bytes memory init = abi.encodeCall(LeanAccount.initialize4337, (signers));
        proxy = LeanAccount(payable(address(new ERC1967Proxy(address(implementation), init))));
        _assertSigners(proxy, signers);
    }

    /// The signers are at a location of their own in the EOA's storage (ERC-7201), away from what other code the
    /// EOA delegates to may keep.
    function test_theSignersAreAtTheirOwnLocation() public {
        assertEq(
            LAYOUT_SLOT,
            keccak256(abi.encode(uint256(keccak256("leanaccount.storage.LeanAccount")) - 1)) & ~bytes32(uint256(0xff))
        );
        _delegate(address(implementation));
        LeanSphincsSigner.Key memory key = _key("alice");
        vm.record();
        _initialize(key);
        (, bytes32[] memory writes) = vm.accesses(alice);
        uint256 first = uint256(keccak256(abi.encode(LAYOUT_SLOT)));
        uint256 longKey = uint256(keccak256(abi.encode(first + 3)));
        for (uint256 i = 0; i < writes.length; i++) {
            uint256 slot = uint256(writes[i]);
            // the length of the list; the two slots of each signer; the two words of the 36-byte key
            assertTrue(
                writes[i] == LAYOUT_SLOT || (slot >= first && slot < first + 4) || slot == longKey
                    || slot == longKey + 1,
                "a write elsewhere"
            );
        }
        assertEq(uint256(vm.load(alice, LAYOUT_SLOT)), 2, "two signers");
        assertEq(vm.load(alice, 0), 0);
    }

    /// An EOA has no proxy to upgrade: it changes its code by delegating again.
    function test_anEoaDoesNotUpgrade() public {
        _delegate(address(implementation));
        _initialize(_key("alice"));
        vm.prank(alice, alice);
        vm.expectRevert(UUPSUpgradeable.UUPSUnauthorizedCallContext.selector);
        account.upgradeToAndCall(address(realFrameCode), "");
    }

    // ------------------------------------------------------------------ later: the same EOA and frame transactions

    /// The EOA delegates again, to LeanAccount: its signers are where they were, and its frame transactions
    /// need the signature of each.
    function test_theEoaDelegatesAgainAndKeepsItsSigners() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _delegate(address(implementation));
        _initialize(key);

        _delegate(address(frameCode));
        _assertSigners(account, _signersOf(key));

        // ECDSA alone; leanSphincs alone; both
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(1, leanSphincsProof, keccak256(_publicKey(key))));
        sigHash = _begin(alice);
        _proveLeanSphincs(key, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceWord));
        _approved(true, key);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);

        // and it still takes user operations
        PackedUserOperation memory op = _pay(account, 1 ether);
        op.signature = _hybrid(aliceKey, key, entryPoint.getUserOpHash(op));
        _handle(op);
        assertEq(recipient.balance, 2 ether);
    }

    /// Without signers the code approves nothing: the EOA is still only what its ECDSA key makes it.
    function test_anEoaWithoutSignersHasNoFrameTransaction() public {
        _delegate(address(frameCode));
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, LeanFrameOnlyAccount.NoSigners.selector);
    }

    // ------------------------------------------------------------------ giving up ECDSA

    /// EIP-7851: the account asks the protocol to delegate it to its own code with ECDSA disabled, in a frame
    /// transaction every signer has signed. Then it removes its ECDSA signer, and is a post-quantum account.
    function test_setSelfDelegate_thenTheEcdsaSignerIsRemoved() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _frameEoa(key);
        assertEq(account.implementation(), address(frameCode));

        _approved(true, key);
        vm.expectEmit(alice);
        emit LeanFrameOnlyAccount.SelfDelegated(address(frameCode));
        assertTrue(_self(abi.encodeCall(LeanFrameOnlyAccount.setSelfDelegate, (address(frameCode)))));
        assertEq(model.pendingDelegate(alice), address(frameCode), "SETSELFDELEGATE");

        // the signers are what they were: both sign, until the account removes one
        bytes32 sigHash = _begin(alice);
        _proveLeanSphincs(key, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, SECP256K1_VERIFIER, aliceWord));
        _approved(true, key);
        assertTrue(
            _self(abi.encodeCall(LeanFrameOnlyAccount.setSigners, (factory.leanSphincsSigners(key.pkSeed, key.pkRoot))))
        );
        _assertSigners(account, factory.leanSphincsSigners(key.pkSeed, key.pkRoot));

        _approved(false, key);
        assertTrue(_senderFrame(recipient, 1 ether, ""));
        assertEq(recipient.balance, 1 ether);
        sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        _verifyReverts(alice, APPROVE_EXECUTION_AND_PAYMENT, _missing(0, leanSphincsProof, keccak256(_publicKey(key))));

        // later, other code for the account
        LeanAccountHarness other = new LeanAccountHarness(entryPoint, frameHelper, model);
        _approved(false, key);
        vm.expectEmit(alice);
        emit LeanFrameOnlyAccount.SelfDelegated(address(other));
        assertTrue(_self(abi.encodeCall(LeanFrameOnlyAccount.setSelfDelegate, (address(other)))));
        assertEq(model.pendingDelegate(alice), address(other));
    }

    /// ECDSA is disabled for ever: not by anyone but the account, not in a transaction its signers have not all
    /// signed, and not for a delegate the account could not run.
    function test_setSelfDelegate_refusesWhatWouldLoseTheAccount() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        bytes32 leanSphincsKey = keccak256(_publicKey(key));
        _delegate(address(frameCode));

        // no signers
        _begin(alice);
        vm.prank(alice);
        vm.expectRevert(LeanFrameOnlyAccount.NoSigners.selector);
        account.setSelfDelegate(address(frameCode));

        _initialize(key);
        // a transaction the leanSphincs key has not signed: one of the ECDSA key, which `verifyFrame` would not
        // approve, but which that key can still send as an ordinary transaction while it has its authority
        bytes32 sigHash = _begin(alice);
        _proveEcdsa(aliceKey, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(1, leanSphincsProof, leanSphincsKey));
        account.setSelfDelegate(address(frameCode));
        // and one the ECDSA key has not signed
        sigHash = _begin(alice);
        _proveLeanSphincs(key, 0, sigHash);
        vm.prank(alice);
        vm.expectRevert(_missing(0, SECP256K1_VERIFIER, aliceWord));
        account.setSelfDelegate(address(frameCode));

        _approved(true, key);
        // someone else
        address[3] memory callers = [address(this), FRAME_ENTRY_POINT, address(entryPoint)];
        for (uint256 i = 0; i < callers.length; i++) {
            vm.prank(callers[i]);
            vm.expectRevert(LeanFrameOnlyAccount.NotSelf.selector);
            account.setSelfDelegate(address(frameCode));
        }
        // no delegate; an address without code; an EOA that is itself delegated
        address[3] memory bad = [address(0), makeAddr("nothing"), makeAddr("delegated")];
        vm.etch(bad[2], abi.encodePacked(hex"ef0100", address(frameCode)));
        for (uint256 i = 0; i < bad.length; i++) {
            vm.prank(alice);
            vm.expectRevert(abi.encodeWithSelector(LeanFrameOnlyAccount.InvalidDelegate.selector, bad[i]));
            account.setSelfDelegate(bad[i]);
        }
        // the instruction halts and no change is recorded
        model.setRefuseDelegation(true);
        vm.prank(alice);
        vm.expectRevert(LeanFrameOnlyAccount.FrameInstructionFailed.selector);
        account.setSelfDelegate(address(frameCode));
        model.setRefuseDelegation(false);

        assertEq(model.pendingDelegate(alice), address(0));
    }

    /// On the code itself and not the model's, where there are no frame transactions: the EOA's ECDSA key gives
    /// the account its signers by an ordinary transaction, and cannot disable itself by one.
    function test_anOrdinaryTransactionCannotDisableEcdsa() public {
        LeanSphincsSigner.Key memory key = _key("alice");
        _delegate(address(realFrameCode));
        _initialize(key);

        vm.prank(alice, alice);
        vm.expectRevert(LeanFrameOnlyAccount.FrameInstructionFailed.selector);
        account.setSelfDelegate{gas: 500_000}(address(realFrameCode));
        assertEq(account.signers().length, 2);

        vm.prank(FRAME_ENTRY_POINT);
        vm.expectRevert(LeanFrameOnlyAccount.FrameInstructionFailed.selector);
        account.verifyFrame{gas: 500_000}();
    }

    /// The code is not an account: it has no signers, and takes none.
    function test_theCodeItselfIsNotAnAccount() public {
        LeanFrameOnlyAccount.Signer[] memory signers = _signersOf(_key("alice"));
        vm.expectRevert(LeanFrameOnlyAccount.AlreadyInitialized.selector);
        frameCode.initialize4337(signers);
        vm.prank(address(frameCode));
        vm.expectRevert(LeanFrameOnlyAccount.AlreadyInitialized.selector);
        frameCode.initialize4337(signers);
        _begin(address(frameCode));
        _verifyReverts(address(frameCode), APPROVE_EXECUTION_AND_PAYMENT, LeanFrameOnlyAccount.NoSigners.selector);
    }
}
