// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {LeanSphincs} from "lean-sphincs/LeanSphincs.sol";
import {IPortableAccountCore} from "./IPortableAccountCore.sol";
import {IVerifier} from "./IVerifier.sol";
import {SignerValidation} from "./SignerValidation.sol";
import {FrameCode} from "./frame/FrameCode.sol";
import {FrameValidation} from "./frame/FrameValidation.sol";
import {EcdsaVerifier} from "./verifiers/EcdsaVerifier.sol";
import {ILeanSphincs, LeanSphincsVerifier} from "./verifiers/LeanSphincsVerifier.sol";

/// @notice Factory when called directly, initial implementation when called through a fresh proxy.
///         The address commits to the two initial keys. Both authorize the choice of wallet code.
/// @dev The canonical deployment requires the same CREATE2 deployer, salt and exact creation code on each chain.
contract AccountBootloader is FrameValidation, IAccount {
    IEntryPoint public constant entryPoint = IEntryPoint(0x433709009B8330FDa32311DF1C2AFA402eD8D009);
    // EntryPoint v0.9 deploys its SenderCreator as its first CREATE. No chain state enters construction.
    address private constant SENDER_CREATOR =
        address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", address(entryPoint), hex"01")))));
    address private constant LEAN_SPHINCS_FRAME_VERIFIER = address(0x81a3);

    uint256 private constant TXPARAM_FRAME_COUNT = 0x09;
    uint256 private constant FRAMEPARAM_RESOLVED_TARGET = 0x00;
    uint256 private constant FRAMEPARAM_MODE = 0x02;
    uint256 private constant FRAMEPARAM_VALUE = 0x08;
    uint256 private constant VERIFY = 1;
    uint256 private constant SENDER = 2;
    uint256 private constant APPROVE_EXECUTION = 2;
    uint256 private constant APPROVE_EXECUTION_AND_PAYMENT = 3;

    IVerifier public immutable ecdsaVerifier;
    IVerifier public immutable leanSphincsVerifier;

    event AccountCreated(address indexed account);

    error NotFactory();
    error NotSenderCreator();
    error NotEntryPoint();
    error NotCreatingProxy();
    error MigrationRequired();
    error InvalidBootFrame();

    constructor() FrameValidation(_deployHelper()) {
        ecdsaVerifier = new EcdsaVerifier();
        leanSphincsVerifier =
            new LeanSphincsVerifier(ILeanSphincs(address(new LeanSphincs())), LEAN_SPHINCS_FRAME_VERIFIER);
    }

    function _deployHelper() private returns (address helper) {
        bytes memory code = FrameCode.FRAME_HELPER;
        assembly ("memory-safe") {
            helper := create(0, add(code, 32), mload(code))
        }
    }

    function hybridSigners(address owner, bytes18 pkSeed, bytes18 pkRoot) public view returns (Signer[] memory list) {
        list = new Signer[](2);
        list[0] = Signer(ecdsaVerifier, abi.encodePacked(owner));
        list[1] = Signer(leanSphincsVerifier, abi.encodePacked(pkSeed, pkRoot));
    }

    /// @notice Convenience for a subsequent signer rotation or EOA initialization.
    function leanSphincsSigners(bytes18 pkSeed, bytes18 pkRoot) external view returns (Signer[] memory list) {
        list = new Signer[](1);
        list[0] = Signer(leanSphincsVerifier, abi.encodePacked(pkSeed, pkRoot));
    }

    function getAddress(address owner, bytes18 pkSeed, bytes18 pkRoot) external view returns (address) {
        _checkSigners(hybridSigners(owner, pkSeed, pkRoot));
        return _predict(abi.encodeCall(this.initializeBootloader, (owner, pkSeed, pkRoot)));
    }

    /// @notice ERC-4337 initCode = address(this) || createAccount(...).
    ///         The first UserOperation calls migrate directly on the new proxy.
    function createAccount(address owner, bytes18 pkSeed, bytes18 pkRoot) external returns (address) {
        require(msg.sender == SENDER_CREATOR, NotSenderCreator());
        return _createAccount(owner, pkSeed, pkRoot);
    }

    /// @notice The DEFAULT deployment frame has the protocol entry point as its caller.
    function createAccountFrames(address owner, bytes18 pkSeed, bytes18 pkRoot) external returns (address) {
        require(msg.sender == FRAME_ENTRY_POINT, NotFrameEntryPoint());
        return _createAccount(owner, pkSeed, pkRoot);
    }

    function _createAccount(address owner, bytes18 pkSeed, bytes18 pkRoot) private returns (address account) {
        require(address(this) == IMPLEMENTATION, NotFactory());
        bytes memory init = abi.encodeCall(this.initializeBootloader, (owner, pkSeed, pkRoot));
        account = _predict(init);
        if (account.code.length != 0) return account;
        account = address(new ERC1967Proxy{salt: 0}(IMPLEMENTATION, init));
        emit AccountCreated(account);
    }

    function _predict(bytes memory init) private view returns (address) {
        bytes32 hash = keccak256(abi.encodePacked(type(ERC1967Proxy).creationCode, abi.encode(IMPLEMENTATION, init)));
        return Create2.computeAddress(0, hash, IMPLEMENTATION);
    }

    /// @dev The proxy constructor runs this by delegatecall from the factory.
    function initializeBootloader(address owner, bytes18 pkSeed, bytes18 pkRoot) external {
        require(msg.sender == IMPLEMENTATION && address(this).code.length == 0, NotCreatingProxy());
        _setInitialSigners(hybridSigners(owner, pkSeed, pkRoot));
    }

    /// @dev The EntryPoint binds the entire migration call and nonce.
    function validateUserOp(PackedUserOperation calldata op, bytes32 hash, uint256 missingFunds)
        external
        returns (uint256 result)
    {
        require(msg.sender == address(entryPoint), NotEntryPoint());
        require(bytes4(op.callData) == IPortableAccountCore.migrate.selector, MigrationRequired());
        result = SignerValidation.validate(_signers(), op.signature, hash);
        if (missingFunds != 0) {
            (bool paid,) = payable(msg.sender).call{value: missingFunds}("");
            // EntryPoint checks the resulting deposit.
            (paid);
        }
    }

    function _authorizeMigration() internal view override {
        require(msg.sender == address(this) || msg.sender == address(entryPoint), NotSelf());
    }

    /// @dev Execution approval covers all subsequent SENDER frames. Allow one zero-value self migration,
    ///      optionally preceded by a separate VERIFY frame paying for it.
    function _checkFrame(uint256 index, uint256 scope) internal override {
        uint256 count = _txParam(TXPARAM_FRAME_COUNT);
        uint256 next = index + 1;
        if (scope == APPROVE_EXECUTION) {
            require(next < count && _frameParam(next, FRAMEPARAM_MODE) == VERIFY, InvalidBootFrame());
            ++next;
        } else {
            require(scope == APPROVE_EXECUTION_AND_PAYMENT, InvalidBootFrame());
        }
        require(
            next + 1 == count && _frameParam(next, FRAMEPARAM_MODE) == SENDER
                && _frameParam(next, FRAMEPARAM_RESOLVED_TARGET) == uint160(address(this))
                && _frameParam(next, FRAMEPARAM_VALUE) == 0,
            InvalidBootFrame()
        );
        // FRAMEDATALOAD at offset zero returns the selector in the first four bytes.
        bytes32 firstWord = _instruction(abi.encodePacked(uint8(6), uint256(0), next));
        // forge-lint: disable-next-line(unsafe-typecast)
        require(bytes4(firstWord) == IPortableAccountCore.migrate.selector, InvalidBootFrame());
    }
}
