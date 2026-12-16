# leanAccount

> [!IMPORTANT]
> **WARNING: REPO IS EXPERIMENTAL AND UNDER ACTIVE DEVELOPMENT. NOT SECURE. EXPECT BREAKING CHANGES.**

A new address commits to an **ordered list of verifier and key pairs**. Every initial signer approves
one wallet installation. **Anyone can deliver that authorization.** The default profile uses one ECDSA
key and one leanSPHINCS key. Both are required. The bootloader accepts other lists too.

```text
                  Initial signers + signed wallet choice
                                    |
              Any submitter calls BootloaderFactory
                                    |
               1. Bootloader at the new proxy address
                 Verify one proof per initial signer
                                    |
                    migrate(implementation, initData)
                                    |
               2. Choose a portable implementation

        LeanAccount       LeanAccountWith4337       Other compatible wallet
        Frames only        Frames + ERC-4337         e.g. ERC-4337 only

               3. Minimal portable account core

                    migrate(implementation, initData)

                 One ordered list at a known location
                 Every signer required for migration
                 Migration retains address and signers
                 Explicit rotation and shared update nonce
```

## Fresh accounts

[`BootloaderFactory`](src/BootloaderFactory.sol) deploys one shared [`Bootloader`](src/Bootloader.sol).
For each new account the factory deploys an [ERC-1967 proxy](https://eips.ethereum.org/EIPS/eip-1967)
pointing to that bootloader. The constructor stores the initial signer list. The bootloader verifies
the installation and hands the proxy over to the chosen wallet. Neither contract needs an EntryPoint,
Frame instructions or a particular signature scheme.

### Authorize once, deliver through any sender

1. Build `initial` from unique `(verifier, key)` pairs. The factory checks for deployed verifier code,
   nonempty keys and a nonempty list. Check the actual code, key encoding and destination's
   `checkSigners(initial)` before committing funds. The factory cannot check scheme-specific key validity.
2. Choose a compatible wallet and sign the digest below with every initial key. Use empty `initData` for
   either Lean wallet. A third-party wallet can define its own setup call.
3. Give the authorization to any submitter. For a fresh address, deployment and installation succeed or
   revert together. On success the proxy holds the same keys, `updateNonce()` is one and the installed
   wallet handles subsequent operations.

```solidity
address account = issuer.getAddress(initial);
bytes32 digest = issuer.bootloader().migrationHash(account, implementation, initData, deadline);
// Each signer signs digest. Concatenate uint16 big-endian length and proof for each, in order.
issuer.createAndMigrate(initial, implementation, initData, deadline, signatures);
```

The EIP-712 domain uses name `Bootloader`, version `1`, the chain ID and the predicted account as
`verifyingContract`. The type is `Migrate(address bootloader,address implementation,bytes initData,uint256 deadline)`.
The `bootloader` field is the issuer's initial implementation. The deadline is a Unix timestamp in seconds.
[`SignerValidation`](src/SignerValidation.sol) requires the ABI-encoded [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913)
`verify` magic value `0x024ad318` from every verifier. A legacy boolean response fails.

The signature binds the wallet, setup and expiry. Anyone who sees it can submit **that exact installation**
before expiry. Setup sees the account itself as `msg.sender`. Do not rely on `tx.origin` for authority or
issue competing authorizations for the same unactivated account. The first successful one takes effect.

**Already deployed?** Anyone can call `issuer.create(initial)` to deploy just the proxy. This grants no
spending or installation authority. `createAndMigrate` refuses to forward signatures into an existing wallet.
If the proxy was deployed first, verify it still runs the expected bootloader with nonce zero and the
expected signers. Call `migrateSigned(implementation, initData, deadline, signatures)` directly on that proxy
with the same proofs. If it already runs the intended wallet, check the installed state before proceeding.

### Who submits and who pays?

| Delivery | Sender | Gas payment |
| --- | --- | --- |
| Ordinary transaction | An existing EOA calls the factory | The EOA |
| [ERC-4337](https://eips.ethereum.org/EIPS/eip-4337) | An existing account executes the factory call in its UserOperation | That account or its paymaster reimburses the bundler |
| [Draft Frames](https://eips.ethereum.org/EIPS/eip-8141) | An existing account calls the factory in a `SENDER` frame | The approved payer |

Alice can use another account she controls or ask a sponsor. The unactivated proxy cannot validate a
UserOperation, approve Frames or pay directly from its balance. There is no reimbursement or first-payment
feature in the bootloader. The outer sender authorizes its own transaction separately. In the 4337 path,
installation runs during **execution** of that sender's operation. Check the operation result and installed
code even if the bundle succeeded. Alice's own first UserOperation can still use nonce zero.

The [relay tests](test/AccountBootloader.t.sol) encode a hybrid installation inside an ECDSA-only sender's
UserOperation in 7,072 bytes, or 7,136 with the test paymaster. A second leanSPHINCS proof for the outer
sender would exceed the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#limitations) 8,192-byte limit.
These measurements do not establish public bundler acceptance.

### Could a prefunded account send its own first Frame transaction?

That is a separate design goal. The [draft deployment sequence](https://eips.ethereum.org/EIPS/eip-8141#example-1b-simple-account-deployment)
allows deployment before the new account approves execution and payment. This bootloader has no
`verifyFrame`. Moving `createAndMigrate` into that deployment frame would still require the installed
wallet's transaction proofs, and the signed deadline check uses `TIMESTAMP`, which the
[draft public mempool rules](https://eips.ethereum.org/EIPS/eip-8141#mempool) restrict during validation.

The [prefunded hybrid test](test/GenericBootloader.t.sol) records eight nonzero slots and 141 runtime bytes
for deployment alone. Under [draft EIP-8037](https://eips.ethereum.org/EIPS/eip-8037#specification) that is
`(8 × 64 + 141) × 1,530 = 999,090` state gas, above the draft 500,000 validation limit. The relay path
deploys during execution. A future native design could commit to the initial keys in the CREATE2 salt,
verify the supplied list and native claims at the sender address, then store the full list after payment
approval. This would change the address recipe and would need testing against both validation gas limits.

### Default credential and address

[`CanonicalVerifiers.hybridSigners(owner, pkSeed, pkRoot)`](src/verifiers/CanonicalVerifiers.sol)
builds the list below. `leanSphincsSigners(pkSeed, pkRoot)` builds the PQ-only list. These optional Solidity
library helpers check the key encodings and pinned verifier runtime hashes, including the underlying
leanSPHINCS EVM verifier. Clients constructing the list themselves should make the same checks.

| Signer | EVM verifier address | Key bytes | Frames proof verifier |
| --- | --- | --- | --- |
| [`EcdsaVerifier`](src/verifiers/EcdsaVerifier.sol) | `0x4389599630CbCE4f4Dc08D5C7a750F8ce663DEdb` | 20-byte nonzero address | `0x81a1` |
| [`LeanSphincsVerifier`](src/verifiers/LeanSphincsVerifier.sol) | `0xc4f039FEF2b4cc8Efc258f15e9B1A83FecB5C6fd` | `bytes18 pkSeed` followed by `bytes18 pkRoot`, with a nonzero root | `0x81a3` |

The [CREATE2](https://eips.ethereum.org/EIPS/eip-1014) address depends on the initial list and deployment recipe.

```solidity
Bootloader bootloader = issuer.bootloader();
IPortableAccountCore.Signer[] memory initial = CanonicalVerifiers.hybridSigners(owner, pkSeed, pkRoot);
bytes memory init = abi.encodeCall(bootloader.initializeBootloader, (initial));
bytes32 hash = keccak256(abi.encodePacked(
    type(ERC1967Proxy).creationCode, abi.encode(address(bootloader), init)
));
address account = Create2.computeAddress(bytes32(0), hash, address(issuer));
```

**What must match across chains?** Deploy the same verifiers and `BootloaderFactory` through the same
deterministic deployer with the same salt. Pin the build, including compiler settings, metadata and dependencies.
The address commits to the verifier addresses, key encodings and order. Removing the transport hooks changes
the factory and bootloader deployment addresses. The canonical verifier addresses remain unchanged. Keep
the original recipe for previously derived addresses, including undeployed ones. Wallets using boolean
verifiers must transition to ERC-7913 records before relying on this release's signature validation.
The chain ID, wallet choice, setup data, payer and transport are absent from the creation inputs.

**What stays local?** Each chain has its own code, signers and nonces. Rotating keys on L1 leaves the original
keys in control of first use on untouched chains. Keep track of the initial public keys for address discovery
and of the original signing authority for future deployments. Check the actual implementation and signer list on
each chain before using the address. Deploying a new bootloader cannot recover an account whose keys are lost.

## Wallets and portability

[`LeanAccount`](src/LeanAccount.sol) implements Frames validation, signer rotation and migration.
[`LeanAccountWith4337`](src/LeanAccountWith4337.sol) inherits it and adds ERC-4337 validation, execution and
signer management. Both transports on that account read the same list. When compatible Frames instructions
and verifiers become available, the wallet can use either path with no account upgrade.

[`IPortableAccountCore`](src/IPortableAccountCore.sol) defines `migrate(implementation, initData)`, `signers()`,
`updateNonce()` and the ERC-7201 layout at `leanaccount.storage.LeanAccount`. Each entry is a verifier address and key bytes.
The ordered list must be nonempty and every signer is required. After boot, rotation can select other
schemes, including a single PQ key. Losing any required key blocks authorized rotation and migration.
There is no threshold recovery or ERC-1271 message validation.

[`PortableAccountCore`](src/PortableAccountCore.sol) implements the common migration procedure.

1. All current signers authorize installation. Later they can authorize a
   [validation update](#validation-updates-on-erc-4337), an explicit execution-time `migrate` call,
   or a `SENDER` self-call for Frames.
2. The destination implementation must accept the live list through `IPortableImplementation.checkSigners`
   and return `SIGNER_STORAGE`. Our implementations perform this check only when called directly.
3. If supplied, `initData` runs by delegatecall into the new code **before** switching. It sees the account's
   storage and the caller of `migrate` (the account for installation or a self-call, the EntryPoint
   for a direct migration UserOperation).
   A revert or change to the signer list or update nonce during setup rolls back migration. Wallets should
   reserve separate storage namespaces for their settings and protect setup functions against later calls.
4. A proxy updates its ERC-1967 implementation slot. A delegated EOA requests `SETSELFDELEGATE`. Its new code
   takes effect at the end of the top-level frame under [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851).

The check catches mismatched storage identifiers and rejected keys. It cannot establish that an arbitrary
verifier implements ERC-7913 correctly or that a third-party wallet will honor future migrations. **Choosing the destination grants it full control.**
Verify the actual code and supported transports on that chain before signing. Installing a Frames-only
implementation on a chain without compatible Frames can strand the account. The bootloader grants itself
no upgrade authority, and neither wallet exposes a separate UUPS upgrade function.

Each Frames signer adapter must map its key to a unique native claim via
[`IFrameVerifier.frameClaim`](src/frame/IFrameVerifier.sol). Dual-wallet adapters also need
[`IVerifier.isKey` and `verify`](src/IVerifier.sol) for the same authority, even before Frames activates.
The checks cannot prove the adapter authenticates the same key on both paths or that a native verifier is active.
Use trusted adapters. `hybridSigners` and `leanSphincsSigners` also work for generic creation, rotations
and EOA initialization.

### Atomic rotation and migration

`migrate` always carries the active signer list forward. To change both keys and code in one authorized
operation, use a typed batch on the installed wallet. The current signers authorize the complete call.
The wallet verifies the incoming keys, rotates the list, then checks the destination against the new list.
A failed step reverts both changes, including consumption of any staged proofs.

| Path | Call |
| --- | --- |
| Frames | `setSignersAndMigrate(next, implementation, initData)` as a `SENDER` self-call with claims from both lists |
| ERC-4337 validation | [Signed rotation and migration](#validation-updates-on-erc-4337) with optional independent application |
| ERC-4337 execution | `setSignersAndMigrate4337(next, proofs, implementation, initData)` directly as UserOperation `callData` |

For ERC-4337, pass an empty proof array after [staging proofs](#erc-4337) if the combined signatures
would exceed the public mempool limit. The migration is last. A delegated EOA continues to run its
previous implementation until the top-level frame commits.

The shared ERC-7201 layout keeps `signers` at its original slot and appends `uint256 updateNonce`.
Initialization starts at zero. The first bootloader migration advances it to one. Each successful
rotation or migration increments it once, so a combined update increments it twice.
Ordinary payments, proof registration and reverted updates leave it unchanged. It is independent of
the EntryPoint and transaction nonces. This release has no cross-chain history replay.

All destinations must support the shared layout and `checkSigners`. A modular wallet with a different
storage layout needs to implement this interface and preserve the signer list and nonce before it can
be used directly. There is no separate arbitrary installation path.

## Four account flows

| User | Starting point | Active wallet | Code changes |
| --- | --- | --- | --- |
| Alice | Fresh proxy with a relayed installation | `LeanAccountWith4337` | `migrate` by ERC-4337 or Frames |
| Bob | Existing EOA via Frames default code | `LeanAccount` | `migrate` by Frames with EIP-7851 |
| Carter | Existing EOA via Frames or sponsored EIP-7702 | `LeanAccountWith4337` | `migrate` by ERC-4337 or Frames with EIP-7851 |
| Dan | Standalone deployment with constructor signers | `LeanAccount` | Fixed code, signer rotation by Frames |

A fresh Frames-only wallet can also use the **bootloader proxy**. It can migrate again through Frames.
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

Each signer signs the EntryPoint's `userOpHash` for ordinary operations or the
[validation update digest](#validation-updates-on-erc-4337) for mandatory changes. Both bind the chain,
account and EntryPoint. Encode a two-byte big-endian length and signature per signer in `signers()` order.
ECDSA uses `r || s || v` over the digest. leanSPHINCS signs `digest || 0x00000000`. Before any update
prefix, hybrid signatures occupy 5,715 bytes and PQ-only signatures occupy 5,648 bytes.

`setSigners4337(next, proofs)` replaces the whole list in a self-call authorized by the current signers. Every
proposed signer supplies a proof of possession over `setSignersHash(next)`, an EIP-712 digest that binds the
account, chain and ordered list. There are two ways to provide the proofs.

- **Inline.** Include the proofs in the rotation UserOperation. A current and a proposed leanSPHINCS signature
  alone exceed the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562#limitations) 8,192-byte limit for a packed
  UserOperation. A direct `handleOps` transaction can still execute an oversized operation if it fits the
  chain's transaction limits.
- **Staged.** Submit `proveSigners4337(next, proofs)` as a separate ordinary transaction. Anyone may relay it.
  It verifies the proofs for the exact proposed list and leaves the active signers unchanged. Then send a
  UserOperation authorized by all current signers with an empty proof array in the validation update,
  or a self-call to `setSigners4337(next, [])` for execution-time rotation. Both consume the recorded proof.
  Alice can drop ECDSA this way by proposing only her existing leanSPHINCS signer. This reduces the
  size of the UserOperation at the cost of a separate proof-registration transaction.

### Validation updates on ERC-4337

An installed [`LeanAccountWith4337`](src/LeanAccountWith4337.sol) can use
[`Validation4337`](src/Validation4337.sol) to commit an update before executing a separate application
call. If that call fails, the update persists as long as the outer transaction succeeds.

For a mandatory update, `op.signature` starts with the four ASCII bytes `BL01`, then the four-byte big-endian
update length, the update bytes and the usual length-prefixed signatures.

| Mandatory change | Update bytes |
| --- | --- |
| Migrate | `bytes20(target)` |
| Rotate | `bytes.concat(bytes20(0), abi.encode(next, proofs))` |
| Rotate and migrate | `bytes.concat(bytes20(target), abi.encode(next, proofs))` |

The source implementation's `validationUpdateHash` uses EIP-712 domain `LeanAccount`, version `1`,
the chain ID and the account address. The type is
`ValidationUpdate(bytes4 version,bytes32 state,bytes32 userOpHash,bytes execution)`.
Use `BL01` for `version`, `keccak256(abi.encode(sourceImplementation, updateNonce, currentSigners))`
for `state` and the full update bytes for `execution`. The EntryPoint's `userOpHash` covers the application
and remains the receipt identifier. It excludes `op.signature`. Paymasters that restrict updates must
also inspect and bind the update bytes.

A migration checks the destination against the resulting signers. With empty `callData`, any compatible
portable destination can be installed, including a Frames-only wallet. A follow-up application requires
the destination to accept the EntryPoint and selector via `supportsExecution4337`. The dual wallet accepts
`execute` and `executeBatch`. A transient flag blocks later validation updates for the same account once
a call is pending in the bundle. This prevents a second update from redirecting the first call.
Third-party wallets accepting the handoff must work immediately with the shared signers and reject
later validation updates while the account's transient slot `keccak256("leanaccount.storage.PendingExecution")`
is set. The selector check alone cannot guarantee either property.

Validation updates never run arbitrary `initData`. For custom setup that must succeed together with
migration, sign the ordinary `userOpHash` with `migrate(target, initData)` as `callData`. That explicit
execution-time route keeps the old implementation on setup failure. Delegated EOAs also use the
execution-time migration route because `SETSELFDELEGATE` takes effect at the end of the outer transaction.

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

For a mandatory update, place `setSigners`, `migrate` or `setSignersAndMigrate` in its own `SENDER` frame.
To run an application only after a successful update, start the next atomic batch with a call to
`requireUpdateSuccess()` on the **source Lean implementation**. This stays callable even after migration.
The guard checks that the preceding frame targeted the sender and succeeded. An application revert leaves
the earlier update intact. See [the modeled update sequences](test/frame/Updates.t.sol).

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
size limit. [`test/AccountBootloader.t.sol`](test/AccountBootloader.t.sol) covers relayed hybrid installation,
sponsorship and a separate first UserOperation. [Validation update tests](test/Validation4337.t.sol)
cover stale authority, mixed bundles, rollback of invalid updates and continued control by the new keys
after a failed application.
[`test/GenericBootloader.t.sol`](test/GenericBootloader.t.sol) covers deterministic creation, PQ-only
installation, an ERC-7913 P-256 verifier, typed relay signatures, destination checks and rollback.
[ERC-4337](test/Updates.t.sol) and [Frames](test/frame/Updates.t.sol) update tests cover atomic rotation,
nonce continuity and migration failure for proxies and delegated EOAs.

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
forge script script/Deploy.s.sol --rpc-url "$RPC_URL" --broadcast --slow --private-key "$KEY"
```

[`Deploy.s.sol`](script/Deploy.s.sol) first deploys or reuses `EcdsaVerifier`, `LeanSphincs` and
`LeanSphincsVerifier` through the shared [CREATE2 deployer](https://eips.ethereum.org/EIPS/eip-7997) with zero
salt. It checks all three addresses and code hashes, including on reruns. To deploy only these dependencies,
add `--sig "deployVerifiers()"` to the command above.

The full script deploys or reuses `BootloaderFactory` (which creates `Bootloader`), the Frame helper,
a blank `LeanAccount` and, if code exists at the canonical EntryPoint address, `LeanAccountWith4337`.
Check the deployer and EntryPoint code on each network. The script does not authenticate those deployments.

[`DeployFrames.s.sol`](script/DeployFrames.s.sol) deploys the same helper and blank `LeanAccount` without
deploying the bootloader. Supply signer adapters separately for EOA initialization.

[`script/e2e.py`](script/e2e.py) uses throwaway account keys and a funded `PRIVATE_KEY`. Set `RPC_URL`,
`BOOTLOADER_FACTORY` and `IMPLEMENTATION` (the dual wallet). The funded key submits the signed installation,
then funds the new account. Separate UserOperations make a hybrid payment, rotate to leanSPHINCS alone
after staging the proof, and make a PQ-only payment. The script submits directly to `handleOps` by default
and can try `BUNDLER_URL` first. It sends real transactions and stores test keys in `script/.e2e.json` or
`E2E_STATE`. Use a disposable environment.

## License

[MIT](LICENSE). The upstream leanSPHINCS submodule and its generated proof-verifier code are available under
the upstream MIT or Apache-2.0 licenses.
