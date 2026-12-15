# leanAccount

> [!IMPORTANT]
> **WARNING: REPO IS EXPERIMENTAL AND UNDER ACTIVE DEVELOPMENT. NOT SECURE. EXPECT BREAKING CHANGES.**

A new account starts with **one ECDSA key and one leanSPHINCS key**. Together they determine the
account address for a given bootloader release. Both keys must sign the first choice of wallet.
The wallet can change later while the address and current signers stay the same.

```text
                 ECDSA address + leanSPHINCS public key
                                   |
                                   v
               1. AccountBootloader  (factory and first code)
                  CREATE2 proxy with both keys in storage
                  ERC-4337 or Frames authorizes migration
                                   |
                     migrate(implementation, initData)
                                   |
                                   v
               2. Wallet implementation at the same address

      LeanAccount     LeanAccountWith4337    ERC-4337 only     Other wallet
      Frames only      Frames + ERC-4337      (external)        (external)

               3. Portable account core shared by all of them

                     migrate(implementation, initData)

                One ordered signer list at a known location
                Every signer required for migration
                Migration retains the address and signers
```

## Fresh accounts

[`AccountBootloader`](src/AccountBootloader.sol) is one contract with two roles. Called directly, it creates
an [ERC-1967](https://eips.ethereum.org/EIPS/eip-1967) proxy. Called through that proxy, it checks the
initial signatures and authorizes only a migration. It has no general execution, rotation or admin entry point.
The proxy constructor runs `initializeBootloader` once. A sponsor can pay for deployment without gaining
authority over the account.

The bootloader takes **no constructor arguments**. It creates its own Frame helper and uses two
independently deployed signer adapters. [`CanonicalVerifiers.sol`](src/verifiers/CanonicalVerifiers.sol)
pins their addresses and the underlying leanSPHINCS EVM verifier. The constructor checks all three
runtime code hashes once. The caller supplies only the keys, in this fixed order.

| Signer | Key bytes | Frames proof verifier |
| --- | --- | --- |
| [`EcdsaVerifier`](src/verifiers/EcdsaVerifier.sol) | 20-byte nonzero address | `0x81a1` |
| [`LeanSphincsVerifier`](src/verifiers/LeanSphincsVerifier.sol) | `bytes18 pkSeed` followed by `bytes18 pkRoot`, with a nonzero root | `0x81a3` |

`bootloader.getAddress(owner, pkSeed, pkRoot)` predicts the address before deployment. Both transports use
this exact [CREATE2](https://eips.ethereum.org/EIPS/eip-1014) recipe.

```solidity
bytes memory init = abi.encodeCall(bootloader.initializeBootloader, (owner, pkSeed, pkRoot));
bytes32 hash = keccak256(abi.encodePacked(
    type(ERC1967Proxy).creationCode, abi.encode(address(bootloader), init)
));
address account = Create2.computeAddress(bytes32(0), hash, address(bootloader));
```

**What must match across chains?** Deploy the same verifier and bootloader creation bytecode through the same
deterministic deployer with the same salt. Pin the build, including compiler settings, metadata and dependencies.
Moving the verifiers out of the bootloader constructor changes the bootloader address and the predicted
account addresses relative to the earlier build. Keep the original bootloader address for existing accounts.
The chain ID, wallet choice, setup data, payer and transport are absent from the creation inputs.

**What stays local?** Each chain has its own code, signers and nonces. Rotating keys on L1 leaves the original
keys in control of first use on untouched chains. Keep track of the initial public keys for address discovery
and of the original signing authority for future deployments. Check the actual implementation and signer list on
each chain before using the address. Deploying a new bootloader cannot recover an account whose keys are lost.

### First use through ERC-4337

This path works before Frames. The bootloader pins EntryPoint v0.9 at
`0x433709009B8330FDa32311DF1C2AFA402eD8D009` and expects its standard `SenderCreator`. A chain can deploy
the bootloader without that EntryPoint. Using ERC-4337 requires the trusted deployment at that address.

```solidity
op.sender = bootloader.getAddress(owner, pkSeed, pkRoot);
op.initCode = abi.encodePacked(
    address(bootloader), abi.encodeCall(bootloader.createAccount, (owner, pkSeed, pkRoot))
);
op.callData = abi.encodeCall(IPortableAccountCore.migrate, (implementation, initData));
```

1. Choose the destination. Use empty `initData` for either Lean implementation. The proxy already has its keys.
2. Fill in the nonce, gas, fees and optional paymaster data. Both keys sign the EntryPoint's `userOpHash`.
   This binds the implementation and setup to the signed operation.
3. EntryPoint asks `SenderCreator` to create the account during validation. During execution, EntryPoint calls
   `migrate` directly on the new proxy. Send payments in subsequent operations through the installed wallet.

Check the **UserOperation** result and `implementation()`. A successful bundle can contain a failed migration.
If validation deployed the proxy and execution reverted, the proxy still points to the bootloader. Read the
next nonce, omit `initCode` and sign a fresh migration. See [the ERC-4337 boot tests](test/AccountBootloader.t.sol).

### First use through Frames

The [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) model supports this sequence. The predicted address
is the transaction sender.

```text
PROOF    ECDSA claim over the transaction signing hash
PROOF    leanSPHINCS claim over the same hash
DEFAULT  bootloader.createAccountFrames(owner, pkSeed, pkRoot) if undeployed
VERIFY   account.verifyFrame() approving execution and payment
SENDER   account.migrate(implementation, initData) with zero value
```

For sponsored use, the account approves execution only and a second `VERIFY` frame approves payment.
The bootloader checks the remaining frames before granting approval. Exactly one zero-value `SENDER` call to
the account's `migrate` selector may follow the approvals. This also excludes extra post-payment calls.

**Draft relay limit.** The [public validation prefix](https://eips.ethereum.org/EIPS/eip-8141#mempool) has
a 500,000 state-gas budget. In the current build a typical new proxy writes eight nonzero storage slots
and deposits 141 bytes of code. Under [EIP-8037](https://eips.ethereum.org/EIPS/eip-8037#specification)
that alone costs `(8 × 64 + 141) × 1,530 = 999,090` state gas. For public relay, an existing account can
first pay for a `DEFAULT` call to `createAccountFrames` **after its own payment approval**. The new account
then omits deployment from its first transaction. The [Frames tests](test/frame/Bootloader.t.sol) model
both sequences. Actual execution gas, proof costs and relay acceptance still need client testing.

## Wallets and portability

[`LeanAccount`](src/LeanAccount.sol) implements Frames validation, signer rotation and migration.
[`LeanAccountWith4337`](src/LeanAccountWith4337.sol) inherits it and adds ERC-4337 validation, execution and
signer management. Both transports on that account read the same list. When compatible Frames instructions
and verifiers become available, the wallet can use either path with no account upgrade.

[`IPortableAccountCore`](src/IPortableAccountCore.sol) defines `migrate(implementation, initData)`, `signers()`
and the ERC-7201 layout at `leanaccount.storage.LeanAccount`. Each entry is a verifier address and key bytes.
The ordered list must be nonempty and every signer is required. After boot, rotation can select other
schemes, including a single PQ key. Losing any required key blocks authorized rotation and migration.
There is no threshold recovery or ERC-1271 message validation.

[`PortableAccountCore`](src/PortableAccountCore.sol) implements the common migration procedure.

1. The current account authorizes the operation. Use a direct `migrate` as ERC-4337 `callData` or a
   `SENDER` self-call for Frames.
2. The destination implementation must accept the live list through `IPortableImplementation.checkSigners`
   and return `SIGNER_STORAGE`. Our implementations perform this check only when called directly.
3. If supplied, `initData` runs by delegatecall into the new code **before** switching. It sees the account's
   storage and the original caller (EntryPoint for a direct UserOperation or the account for a Frames self-call).
   A revert or change to the signer list rolls back migration. Wallets should reserve separate storage
   namespaces for their settings and protect setup functions against later calls.
4. A proxy updates its ERC-1967 implementation slot. A delegated EOA requests `SETSELFDELEGATE`. Its new code
   takes effect at the end of the top-level frame under [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851).

The check catches mismatched storage identifiers and rejected keys. **Choosing the destination grants it full control.**
Verify the actual code and supported transports on that chain before signing. Installing a Frames-only
implementation on a chain without compatible Frames can strand the account. The bootloader grants itself
no upgrade authority, and neither wallet exposes a separate UUPS upgrade function.

Each Frames signer adapter must map its key to a unique native claim via
[`IFrameVerifier.frameClaim`](src/frame/IFrameVerifier.sol). Dual-wallet adapters also need
[`IVerifier.isKey` and `verify`](src/IVerifier.sol) for the same authority, even before Frames activates.
The checks cannot prove the adapter authenticates the same key on both paths or that a native verifier is active.
Use trusted adapters. `hybridSigners` and `leanSphincsSigners` are convenience encoders for rotations
and EOA initialization. Only the hybrid list is available at canonical creation.

## Four account flows

| User | Starting point | Active wallet | Code changes |
| --- | --- | --- | --- |
| Alice | Fresh bootloader proxy via ERC-4337 | `LeanAccountWith4337` | `migrate` by ERC-4337 or Frames |
| Bob | Existing EOA via Frames default code | `LeanAccount` | `migrate` by Frames with EIP-7851 |
| Carter | Existing EOA via Frames or sponsored EIP-7702 | `LeanAccountWith4337` | `migrate` by ERC-4337 or Frames with EIP-7851 |
| Dan | Standalone deployment with constructor signers | `LeanAccount` | Fixed code, signer rotation by Frames |

A fresh Frames-only wallet can now also use the **bootloader proxy**. It can migrate again through Frames.
Dan's standalone version takes a nonempty signer list and the helper address in its constructor and keeps
fixed code. A blank `LeanAccount` deployment is a migration or EOA delegation target.

### Bob and Carter · existing EOAs skip the bootloader

Under the [Frames default-code migration proposal](https://eips.ethereum.org/EIPS/eip-8141#example-1c-moving-an-account-without-code-to-a-wallet),
an EOA with no code supplies claims for its original ECDSA key and all incoming signers. Default code
approves the operation. An atomic pair of `SENDER` frames installs the ECDSA-disabled delegation to the
chosen wallet and self-calls `initialize(signers)`. Initialization checks every incoming claim, so failure
must also roll back installation. Use a fresh ECDSA co-signer if keeping a hybrid policy. The legacy EOA
key authorizes the transition. [EIP-8151](https://eips.ethereum.org/EIPS/eip-8151) separately addresses
application-level `ecRecover` signatures.

Once delegated to `LeanAccountWith4337` via `0xef0101`, Carter uses empty `initCode` for normal operations.
The pinned EntryPoint's `0x7702` marker recognizes `0xef0100` only. With empty `initCode` the UserOperation hash
does not bind the delegate. Verify the current designation before signing. Native `0xef0101` dispatch and
bundler support remain untested.

### Carter · sponsored setup before Frames

An [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegation, initialization and first action can be
sponsored in one bundle even when the EOA holds zero ETH.

1. The original EOA signs the delegation to `LeanAccountWith4337` and separately signs
   `implementation.sponsoredSetupHash(eoa, signers)`. The EIP-712 domain remains `LeanAccount` version `1`
   with the chain ID and EOA as `verifyingContract`. The message binds the implementation and ordered keys.
2. Set `initCode` to the 20-byte `bytes20(hex"7702")` marker followed by the ABI call to
   `initializeSponsored4337(signers, setupSignature)`. Include the paymaster and first action.
   Every incoming signer signs the UserOperation hash, which substitutes the delegate for the marker.
3. Submit the operation with [`eip7702Auth`](https://eips.ethereum.org/EIPS/eip-4337#support-for-eip-7702-authorizations).
   Only the EntryPoint's `SenderCreator` may invoke the sponsored initializer on the delegated EOA.
   A self-funded EOA can still use a self-call to `initialize4337(signers)`.

**EIP-7702 alone leaves legacy ECDSA authority active.** On chains with EIP-7851, Carter can use a direct
`migrate(address(implementation), "")` as the first action to request retirement while retaining the same
wallet. This route needs no Frames. If execution fails, setup can persist with legacy delegation intact.
Check the UserOperation result, the actual `0xef0101` designation and `signers()` before treating retirement
as complete. See [the sponsored setup tests](test/SponsoredSetup.t.sol).

## Signing and rotation

### ERC-4337

Each signer signs the EntryPoint's `userOpHash`, which commits to the chain, account and EntryPoint. The
signature field contains a two-byte big-endian length and the signature for each signer, in `signers()` order.
An ECDSA signer uses `r || s || v` over the hash. leanSPHINCS signs `userOpHash || 0x00000000`. The hybrid
envelope is 5,715 bytes. The PQ-only envelope is 5,648 bytes.

`setSigners4337(next, proofs)` replaces the whole list in a self-call authorized by the current signers. Every
proposed signer supplies a proof of possession over `setSignersHash(next)`, an EIP-712 digest that binds the
account, chain and ordered list. There are two ways to provide the proofs.

- **Inline.** Include the proofs in the rotation UserOperation. A current and a proposed leanSPHINCS signature
  alone exceed the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#limitations) 8,192-byte limit for a packed
  UserOperation. A direct `handleOps` transaction can still execute an oversized operation if it fits the
  chain's transaction limits.
- **Staged.** Submit `proveSigners4337(next, proofs)` as a separate ordinary transaction. Anyone may relay it.
  It verifies the proofs for the exact proposed list and leaves the active signers unchanged. Then send a
  UserOperation authorized by all current signers, with the account calling itself through `execute` to run
  `setSigners4337(next, [])`. The call consumes the recorded proof and changes the signers. Alice can drop
  ECDSA this way by proposing only her existing leanSPHINCS signer. This reduces the size of the UserOperation
  at the cost of a separate proof-registration transaction.

### Frames

A `PROOF` frame proves a `(verifier, key, message)` claim. For an operation, its zero message selects the
canonical transaction signing hash. `verifyFrame()` checks `HASCLAIM` for every active signer against that hash
and calls `APPROVE` for the scope requested by the frame. The protocol then executes the `SENDER` frames as the
account. The account adapters define which claims to check through
[`IFrameVerifier`](src/frame/IFrameVerifier.sol).

The ECDSA adapter uses the protocol's secp256k1 proof verifier at `0x81a1`, with `v || r || s` and `v` equal to
0 or 1. The leanSPHINCS adapter uses `keccak256(pkSeed || pkRoot)` as its claim key. Its proof is the 36-byte
public key followed by the 5,646-byte signature. The canonical adapter targets the draft native proof
verifier at `0x81a3`.

To rotate through Frames, supply claims from every current and proposed signer, then call `setSigners(next)` in
a `SENDER` frame targeting the account itself.

## Build and test

Clone with `--recurse-submodules`, or run `git submodule update --init --recursive` in an existing checkout.
The build uses Solidity 0.8.33, via IR, with a Cancun EVM target.

```sh
forge test
forge test --isolate -vv
python3 script/kat.py --check
python3 script/yul.py --check
```

If needed, pass `forge test --use /path/to/solc-0.8.33` and set `SOLC` to that executable for `script/yul.py`.
Both the pinned upstream reference signer and a Solidity test signer are used. The Solidity signer is for tests
only and derives different keys from upstream for the same seed.

[`test/LeanAccount.t.sol`](test/LeanAccount.t.sol) runs the ERC-4337 path against an actual EntryPoint v0.9 in
Foundry. It covers execution and signer replacement, including staged rotation within the UserOperation
size limit. [`test/AccountBootloader.t.sol`](test/AccountBootloader.t.sol) covers deterministic creation, first
migration, sponsorship, incompatible destinations and failed setup followed by a retry.

[`test/frame`](test/frame) models the Frame instructions, proof verification, approvals and delegated execution.
It separately checks the generated instruction helper and contract proof verifier. The model supplies the
transaction signing hash and uses Prague delegation for dispatch. It does not validate network transaction
encoding, actual `0xef0101` dispatch, live inclusion or live Frame gas budgets.

The upstream verifier and reference signer come from
[`ethereum/lean-sphincs`](https://github.com/ethereum/lean-sphincs) at
`79f5ff35279a9925965e460dd00649b293465926`. The pinned profile is `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`.
Upstream labels this revision under audit and unsuitable for production. The scheme specifies 340,000 signatures
for a standard key and 32,610,000 for an automated key. Distinct signed digests count across transports,
including operations that never land and signer-possession proofs.

The test suite checks the upstream verifier hash against the one pinned in [`script/yul.py`](script/yul.py).
That script generates an optional contract `PROOF` verifier for the same scheme and embeds the Yul helper used
to issue Frame instructions.

## Deployment

After checking the chain and using a test key, run the deployment script for the required profile.

```sh
forge script script/Deploy.s.sol --rpc-url "$RPC_URL" --broadcast --private-key "$KEY"
```

[`Deploy.s.sol`](script/Deploy.s.sol) first deploys or reuses `EcdsaVerifier`, `LeanSphincs` and
`LeanSphincsVerifier` through the shared [CREATE2 deployer](https://eips.ethereum.org/EIPS/eip-7997) with zero
salt. It checks all three addresses and code hashes, including on reruns. To deploy only these dependencies,
add `--sig "deployVerifiers()"` to the command above.

The full script then deploys or reuses the bootloader, a blank `LeanAccount` and, if code exists at the
canonical EntryPoint address, `LeanAccountWith4337`. Both targets use the bootloader's helper. Check the
deployer and EntryPoint code on each network. The script does not authenticate those deployments.

[`DeployFrames.s.sol`](script/DeployFrames.s.sol) is an alternative for a Frames delegation target without
deploying the bootloader. It deploys its own deterministic helper, so the resulting `LeanAccount` address
differs from the one above. Supply signer adapters separately for EOA initialization.

[`script/e2e.py`](script/e2e.py) uses throwaway account keys and a funded `PRIVATE_KEY`. Set `RPC_URL`,
`BOOTLOADER` and `IMPLEMENTATION` (the dual wallet). It deploys and migrates, sends a hybrid payment, stages
a rotation to leanSPHINCS alone and sends a PQ-only payment. It submits directly to `handleOps` by default
and can try `BUNDLER_URL` first. It sends real transactions and stores test keys in `script/.e2e.json` or
`E2E_STATE`. Use a disposable environment.

## License

[MIT](LICENSE). The upstream leanSPHINCS submodule and its generated proof-verifier code are available under
the upstream MIT or Apache-2.0 licenses.
