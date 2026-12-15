# leanAccount

> [!IMPORTANT]
> **WARNING: REPO IS EXPERIMENTAL AND UNDER ACTIVE DEVELOPMENT. NOT SECURE. EXPECT BREAKING CHANGES.**

One account core for [Frame transactions](https://eips.ethereum.org/EIPS/eip-8141), with an optional
[ERC-4337](https://eips.ethereum.org/EIPS/eip-4337) entry point. The two profiles share the signer list, storage
layout and authorization rule. Every active signer must authorize an operation.

| Contract | Entry points | Deployment |
| --- | --- | --- |
| [`LeanFrameOnlyAccount`](src/frame/LeanFrameOnlyAccount.sol) | Frames | Standalone with constructor signers, or as the delegate for an existing EOA |
| [`LeanAccount`](src/LeanAccount.sol) | ERC-4337 v0.9 and Frames | ERC-1967 proxy created by [`LeanAccountFactory`](src/LeanAccountFactory.sol), or as the delegate for an existing EOA |

A signer is an `(IVerifier verifier, bytes key)` pair. The account stores signers in order in its own ERC-7201
storage. On a dual account, `setSigners` and `setSigners4337` replace the **same** list returned by `signers()`.
The next validation on either path uses the updated list.

A wallet can use the factory's `leanSphincsSigners(pkSeed, pkRoot)` helper for a single PQ signer, or
`hybridSigners(owner, pkSeed, pkRoot)` for ECDSA **and** leanSPHINCS. The helpers return the same
`LeanFrameOnlyAccount.Signer[]` type for either profile and can be replaced by wallet-side encoding. The account
routes verification through the selected adapters.

Each adapter must map the key to a Frames claim with `frameClaim`. A `LeanAccount` adapter must also
implement `isKey` and `verify` for the same signing authority. This applies even before Frames activates.
`checkSigners` checks the mapping, rejects duplicate Frame claims and, on a dual account, checks key eligibility.
It cannot establish that the two paths authenticate the same key or that the network supports the chosen proof
verifier. An adapter and its selected proof verifier are part of the account's signing authority: a permissive
or changeable verifier can bypass the intended signer policy or lock the account.

The hybrid policy requires both signatures on every operation. It can tolerate a forgery in one scheme while the
other remains sound and required. Losing any required key leaves the account unable to authorize a signer
change. The contracts have no recovery threshold or ERC-1271 message validation.

## Four account flows

| User | Deployment | Rotate signers | Change implementation |
| --- | --- | --- | --- |
| Alice | `LeanAccount` proxy | ERC-4337 or Frames | UUPS |
| Bob | EOA delegated to `LeanFrameOnlyAccount` | Frames | `setSelfDelegate` |
| Carter | EOA delegated to `LeanAccount` | ERC-4337 or Frames | `setSelfDelegate` |
| Dan | Standalone `LeanFrameOnlyAccount` | Frames | Fixed at deployment\* |

\* Ellen's case, a deployed Frames-only account with an upgradeable implementation, is out of scope.

### Alice · ERC-4337 now, Frames later

Alice picks the signer list and computes her address using `factory.getAddress(signers)`. The first ERC-4337
UserOperation can carry the factory call in `initCode`. The factory creates an ERC-1967 proxy and calls
`initialize4337(signers)` in its constructor. Deployment, ERC-4337 validation and ERC-4337 signer changes use
ordinary EVM instructions, so Alice can do these before Frames activates.

The deployed implementation already contains both entry points. On a network that activates compatible Frame
instructions and proof verifiers, Alice's wallet can submit a Frame transaction from the same address with the
same signers. Neither an upgrade nor another migration transaction is needed for this transport change. Alice
can keep submitting through ERC-4337 on that account. The implementation and verifier settings must match the
network for each route. The draft native verifier addresses are provisional. Alice's factory proxy also
supports user-authorized UUPS upgrades.

### Bob · migrate an existing EOA to Frames only

Bob starts with an EOA that has no code. Under
[EIP-8141’s EOA migration flow](https://eips.ethereum.org/EIPS/eip-8141#example-1c-moving-an-account-without-code-to-a-wallet), he includes proof frames for the EOA's legacy ECDSA key and all proposed account signers. The default code
checks the ECDSA claim and approves the transaction. An atomic pair of `SENDER` frames then installs the
ECDSA-disabled delegation to `LeanFrameOnlyAccount` using the default-code `set-delegate` operation and calls
`initialize(signers)` on Bob's address.

The initializer checks all proposed signers' claims. If it fails, the atomic batch also reverts the delegation.
Bob retains his address and uses the initialized signer list for later Frames transactions. The EIP-7851
designation disables legacy ECDSA transaction origination and redelegation via EIP-7702. Existing
application-level signatures that use `ecRecover` are covered separately by
[EIP-8151](https://eips.ethereum.org/EIPS/eip-8151).

### Carter · migrate an existing EOA and keep both transports

Carter follows the same atomic procedure with the `LeanAccount` implementation as his delegate.
`initialize(signers)` initializes the shared signer list for both entry points. If Carter wants a hybrid signer
list, he should use a fresh ECDSA signer alongside the PQ signer. His retired legacy EOA key should serve only
to authorize the bootstrap.

Once initialized through Frames, Carter uses an empty `initCode` in ERC-4337 operations, with no factory or
EIP-7702 authorization. The bundled EntryPoint v0.9 recognizes only `0xef0100` in its `0x7702` marker path,
while EIP-7851 installs `0xef0101`. An empty `initCode` skips that legacy marker path. The resulting
UserOperation hash uses normal ERC-4337 binding and leaves the delegate address outside the hash. Wallets should check
the current delegation before signing, and a live client and bundler must be tested with the actual `0xef0101`
designation.

#### Sponsored setup before Frames

On an [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) chain, a bundler and paymaster can cover Carter's
delegation, setup and first action in one transaction. The EOA can start with zero ETH.

1. The EOA signs the delegation to `LeanAccount` and separately signs the EIP-712 digest returned by
   `implementation.sponsoredSetupHash(eoa, signers)`. The delegation alone does not bind the signer list.
   The EIP-712 domain is `LeanAccount` version `1` with the chain ID and the EOA as `verifyingContract`.
   The message is `Initialize4337(address implementation,Signer[] signers)` with ordered verifier/key pairs.
2. Set `initCode` to `bytes20(hex"7702")` followed by the ABI call to
   `initializeSponsored4337(signers, setupSignature)`. Include the paymaster data and first action.
   Every incoming signer signs the UserOperation hash. For hashing, EntryPoint v0.9 substitutes the
   delegate address for the 20-byte marker.
3. Submit the operation with the delegation as [`eip7702Auth`](https://eips.ethereum.org/EIPS/eip-4337#support-for-eip-7702-authorizations).
   Only the EntryPoint's `SenderCreator` can run this initializer, once, on an EOA delegated to this implementation.

EIP-7702 alone leaves the original ECDSA key able to redelegate. If setup fails, the delegation can still
persist. Check both the designation and `signers()` before retrying. See the [sponsored setup tests](test/SponsoredSetup.t.sol).

### Dan · deploy a fresh Frames-only account

Dan supplies a nonempty signer list and the address of the predeployed `FrameHelper` to the `LeanFrameOnlyAccount`
constructor. A generic [EIP-7997 CREATE2 deployer](https://eips.ethereum.org/EIPS/eip-7997) can deploy it from the
salt and creation code, including those constructor arguments. Dan can then send native Frames from that address.
There is no dedicated Frames account factory. The signer-list helpers are optional tooling.

The [EIP-8141 deploy-and-spend shape](https://eips.ethereum.org/EIPS/eip-8141#example-1b-simple-account-deployment)
uses the predicted address as sender, with `PROOF`, `DEFAULT` deployment, `VERIFY`, then `SENDER` frames. The
Foundry model tests that sequence. Under the draft gas rules, the contract's code deposit alone exceeds the
500,000 state-gas public-mempool budget before approval. For public relay, deploy it first in a separate
transaction, then submit its first Frame transaction. The first deployment can also be a `SENDER` frame in a
transaction paid for and authorized by an existing account.

Dan's code is fixed at deployment. His signer list lives in storage and can change. To replace one PQ key
with another, Dan supplies `PROOF` frames for both keys over the same transaction hash. The current key
authorizes `verifyFrame()`. A `SENDER` frame then calls `setSigners([newSigner])` on Dan's address. The
function checks both claims and replaces the list in storage. No delegation or upgrade is involved.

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
public key followed by the 5,646-byte signature. The deployment script defaults that adapter to the draft native
proof verifier at `0x81a3`.

To rotate through Frames, supply claims from every current and proposed signer, then call `setSigners(next)` in
a `SENDER` frame targeting the account itself.

### Changing the implementation

- **Alice's proxy** stores the implementation address. The current `LeanAccount` implementation provides
  the UUPS upgrade function. All current signers authorize a self-call to `upgradeToAndCall(next, data)`
  through ERC-4337 or Frames. The factory has no upgrade authority. The new implementation must support UUPS.
- **Bob and Carter's delegated EOAs** use a `SENDER` self-call to `setSelfDelegate(next)` with claims from
  every current signer. The legacy ECDSA authority stays disabled.
- **Dan's direct deployment** has neither an implementation pointer nor an EOA delegation to change.

Any replacement implementation must understand the existing signer state or provide a compatible migration.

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
Foundry. It covers factory deployment, execution and signer replacement, including staged rotation within the
UserOperation size limit. [`test/frame`](test/frame) models the Frame instructions, proof verification,
approvals, and delegated execution, and separately checks the generated instruction helper and contract proof
verifier. The model supplies the transaction signing hash and emulates delegation. It does not validate network
transaction encoding, actual `0xef0101` dispatch, live inclusion or live Frame gas budgets.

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

```sh
forge script script/Deploy.s.sol --rpc-url "$RPC_URL" --broadcast --private-key "$KEY"
forge script script/DeployFrames.s.sol --rpc-url "$RPC_URL" --broadcast --private-key "$KEY"
```

[`Deploy.s.sol`](script/Deploy.s.sol) deploys the shared `FrameHelper`, the upstream EVM verifier, the two
signer adapters, the dual implementation and its factory. It uses EntryPoint v0.9
(`0x433709009B8330FDa32311DF1C2AFA402eD8D009`) unless `ENTRY_POINT` is set. Set `LEAN_SPHINCS_FRAME_VERIFIER` to
override the default Frame proof verifier (`0x81a3`). Deployment and ERC-4337 operations do not require that
proof verifier to be active. Both scripts deploy or reuse the same `FrameHelper` deterministically. Each account
implementation checks the helper's runtime code hash at construction, and Dan's deployment frame creates only
his account. Matching deployment code, constructor inputs and deployer can produce the same addresses across
chains.

[`DeployFrames.s.sol`](script/DeployFrames.s.sol) deploys the blank `LeanFrameOnlyAccount` implementation for EOA
delegation and ensures the helper exists. Dan supplies the signer list at construction. Bob supplies it when
initializing his delegated EOA. Obtain the verifier addresses for those lists separately, for example from
the output of `Deploy.s.sol`.

[`script/e2e.py`](script/e2e.py) exercises the ERC-4337 lifecycle on a specified live chain, using throwaway
keys and a funded environment. It tries a configured bundler and can fall back to direct EntryPoint submission.
The [December 9 Sepolia deployment](https://github.com/ethereum/lean-account/blob/5c72479/README.md) was a
previous revision. It recorded
[four operations included by Candide](https://sepolia.etherscan.io/address/0x57204273D6EA635A5F960Acdf46b435393cD6184), from hybrid initialization and payments to an ECDSA drop and a PQ-only payment. That run does not establish
deployment, gas measurements, or live Frame compatibility for this revision.

## License

[MIT](LICENSE). The upstream leanSPHINCS submodule and its generated proof-verifier code are available under
the upstream MIT or Apache-2.0 licenses.
