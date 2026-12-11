# leanAccount

An account with a list of signers. By default it has two, an ECDSA key and a
[leanSphincs](https://github.com/ethereum/lean-sphincs) key, and every transaction needs both. The ECDSA signer
can be removed, which leaves a post-quantum account, and any other scheme can be plugged in.

It comes in two layers:

- **`LeanAccount`, for today**: an ERC-4337 account. It is what gets deployed now. An account can change its own
  code, so it is not left behind by what comes next.
- **`LeanFrameAccount`, for later**: `LeanAccount` and the frame transactions of EIP-8141, and for an EOA the end
  of its ECDSA key ([EIP-7851](https://eips.ethereum.org/EIPS/eip-7851)). Both are drafts that no client runs. An
  account of today becomes one of these by upgrading itself, at the same address and with the same signers.

| File | |
|---|---|
| [src/LeanAccount.sol](src/LeanAccount.sol) | the account: its signers, the validation of user operations, its upgrade; `BaseAccount` (account-abstraction v0.9) for the rest |
| [src/IVerifier.sol](src/IVerifier.sol) | what a signature scheme is to an account |
| [src/verifiers/EcdsaVerifier.sol](src/verifiers/EcdsaVerifier.sol) | ECDSA, secp256k1 |
| [src/verifiers/LeanSphincsVerifier.sol](src/verifiers/LeanSphincsVerifier.sol) | leanSphincs, over upstream's verifier |
| [lib/lean-sphincs](https://github.com/ethereum/lean-sphincs) | upstream, a submodule: its verifier (`evm/src/LeanSphincs.sol`) and reference signer (`evm/sphincs.py`) |
| [src/LeanAccountFactory.sol](src/LeanAccountFactory.sol) | makes the account of a list of signers (CREATE2) |
| [script/Deploy.s.sol](script/Deploy.s.sol) | deploys the above |
| [src/frame/LeanFrameAccount.sol](src/frame/LeanFrameAccount.sol) | later: the same account, with frame transactions and EIP-7851 |
| [yul/LeanSphincsProof.yul](yul/LeanSphincsProof.yul) | later: the same verifier, for the PROOF frames of EIP-8141 (generated) |
| [yul/FrameHelper.yul](yul/FrameHelper.yul) | later: the instructions of EIP-8141 and EIP-7851 the account executes |
| [script/DeployFrames.s.sol](script/DeployFrames.s.sol) | later: deploys those, on a chain that has the two EIPs |
| [src/LeanBunkerAccount.sol](src/LeanBunkerAccount.sol) | an alternative, apart from all of the above: single-use ECDSA keys, [see below](#leanbunkeraccount-bunker-mode) |
| [src/LeanBunkerAccountFactory.sol](src/LeanBunkerAccountFactory.sol) | makes the `LeanBunkerAccount` of a list of keys (CREATE2) |
| [script/DeployBunker.s.sol](script/DeployBunker.s.sol) | deploys those two |

`LeanBunkerAccount` is a different kind of account, an intermediate mitigation and not a post-quantum scheme: see
[LeanBunkerAccount](#leanbunkeraccount-bunker-mode). It shares no code with `LeanAccount`, and a user operation of one is not one of the other.

## The account

A signer is a key and the verifier of its scheme, `(IVerifier verifier, bytes key)`. A user operation is valid
when every signer of the account has signed its hash. Its `signature` is, for each signer in the order of
`signers()`,

    length (2 bytes, big-endian) || signature

and nothing after. For the default account that is 5,715 bytes:

    0x0041 || ECDSA signature (65 bytes) || 0x160e || leanSphincs signature (5,646 bytes)

Both sign the EntryPoint's `userOpHash` (EIP-712: it binds the account, the EntryPoint and the chain). ECDSA signs
the hash itself, `r || s || v`. leanSphincs signs messages of exactly 36 bytes: the hash, then four zero bytes.

Both are required, so the account holds as long as one of the two schemes does: a quantum attack on ECDSA does
not open it, and neither does a flaw in leanSphincs or its verifier. What is not one signature per signer fails
validation (`SIG_VALIDATION_FAILED`) and does not revert; every signer is checked, the first one failing or not.

    signers = factory.hybridSigners(owner, pkSeed, pkRoot)    // the default: ECDSA, then leanSphincs
    signers = factory.leanSphincsSigners(pkSeed, pkRoot)      // no ECDSA from the start
    account = factory.createAccount(signers)                  // or as initCode of the first user operation
    address = factory.getAddress(signers)                     // before it is made

The leanSphincs key is 36 bytes, `pkSeed || pkRoot` (`P` and `root` in the specification). The address of an
account is fixed by its first signers, in their order.

### Changing the signers

The list changes only by a call of the account to itself: a user operation, signed by every current signer, whose
`execute` or `executeBatch` targets the account.

    account.removeSigner(verifier, key)          // the others keep their order; the last one cannot be removed
    account.addSigner(verifier, key, proof)      // at the end of the list

- **Dropping ECDSA** is `removeSigner(ecdsaVerifier, abi.encodePacked(owner))`, signed by both keys. From then on a
  user operation carries the leanSphincs signature alone (`0x160e ||` 5,646 bytes).
- **A new key** in the place of an old one is one `executeBatch`: `addSigner` of the new, `removeSigner` of the old.
- **Another scheme** is a contract with the two functions of `IVerifier`, `isKey(key)` and
  `verify(key, hash, signature)`, and no state: one deployment serves every account.

`proof` is a signature of `account.addSignerHash(verifier, key)` under the key to add (an EIP-712 hash:
`AddSigner(address verifier,bytes key)`, domain `LeanAccount` version `1`, this chain, this account). Since every
signer must sign every operation, a signer whose signatures never verify would lock the account for good; the
proof shows that this key signs with this verifier before it is added.

### What an account is

A proxy (ERC-1967) to `LeanAccount`, made by the factory and given its signers as it is made; or an EOA that has
delegated to `LeanAccount` (EIP-7702, which mainnet has) and given itself its signers, by a transaction of its
ECDSA key to itself. Either is the same account. The signers are in the account's own storage, at a location of
their own (ERC-7201, `leanaccount.storage.LeanAccount`); the verifiers and the factory have none. `execute` and
`executeBatch` are `BaseAccount`'s, open to the EntryPoint only. The account receives ETH (a `transfer` of 2,300
gas does not reach a proxy), ERC-721 and ERC-1155.

Left out: ERC-1271 (`isValidSignature`), thresholds (k of n signers), recovery. Losing any one key of the list
loses the account.

Do not sign anything else with a key of an account: a signature of any 32 bytes is a signature of the user
operation with that hash.

### Changing the code

An account can leave its code for other code: `upgradeToAndCall(newImplementation, data)` (UUPS), by a call of the
account to itself, so by a user operation every signer has signed. The address, the balance and the signers stay.
It takes only a contract that declares itself the code of such a proxy (`proxiableUUID`), which a mistaken address
does not.

This is what lets an account of today take frame transactions when they exist: it upgrades to `LeanFrameAccount`.
It also means that the code of an account is what its signers last chose, not a fixed thing: with all the
signatures one can replace it by anything, as one can move everything the account holds. An EOA has no proxy: it
changes its code by delegating again, and finds its signers where they were.

## Frame transactions (EIP-8141)

`LeanFrameAccount` is `LeanAccount` with one more entry point, `verifyFrame()`. It adds no storage: the signers
are the same as for user operations, and so is the rule: every signer. An account gets there by upgrading
([above](#changing-the-code)), an EOA by delegating to it.

None of it is in what is deployed today. The verifiers of user operations know nothing of frame transactions:
`LeanFrameAccount` is deployed with what stands for their signatures there (`frameClaim`), and asks the verifier of
any other scheme (`IFrameVerifier`).

It is written against the EIP as it is on ethereum/EIPs master at `7dbd3287` (2026-12-10). Since `7188434f`
(2026-12-05) a signature is no longer handed to the account. It is the proof of a `PROOF` frame, which the
protocol checks with the scheme's verifier before any other frame runs; the account sees only the resulting
claim, `(verifier, key, message)`, and tests for it with `HASCLAIM`. A frame transaction of a default account:

| frame | mode | target | data |
|---|---|---|---|
| 0 | PROOF | `SECP256K1_VERIFIER` (`0x81a1`) | the owner's address in a word, 32 zero bytes, `v \|\| r \|\| s` (v is 0 or 1) |
| 1 | PROOF | `LeanSphincsProof` | `keccak256(pkSeed \|\| pkRoot)`, 32 zero bytes, `pkSeed \|\| pkRoot \|\| signature` |
| 2 | VERIFY, flags 3 | the account | `verifyFrame()` |
| 3... | SENDER | anything | the calls, made by the protocol as the account |

The 32 zero bytes are the message of the claim: zero stands for the transaction's signature hash, which covers
every frame, so both keys sign the whole transaction. leanSphincs signs that hash followed by four zero bytes, as
for a user operation. `verifyFrame` takes the claim of each signer (`frameClaim`), requires all of
them on the signature hash, and approves what the frame's flags allow: execution, payment, or both. With flags 1
the account pays for another sender's transaction, on the claims of its own signers.

The signers change as before, by a call of the account to itself: a `SENDER` frame whose target is the account,
with `removeSigner` or `addSigner` as its data. Dropping ECDSA is the same call as in a user operation.

**Which leanSphincs.** The EIP has a leanSPHINCS verifier of its own (`LEANSPHINCS_VERIFIER`, `0x81a3`), but for
another parameter set: 16-byte hashes and 7,740-byte signatures (the `lean_sphincs` crate of leanEthereum/leanVM,
since 2026-12-10; EthLib's module before). This account uses the parameter set
of ethereum/lean-sphincs only, so its PROOF frame names a contract, `LeanSphincsProof`. A verifier of PROOF frames
may call no other contract and rejects by reverting, where upstream's `LeanSphincs.sol` takes ABI arguments and returns
false; so `LeanSphincsProof` is that file's assembly, copied by `script/yul.py`, with another input and a revert
in the place of each rejection. The tests compare the two on the same signatures.

What that costs today: the contract runs in the EVM, 92,000 gas a verification, against 13,200 for the
protocol's own verifier of the other parameter set, about 7 times. The difference is the EVM, not the scheme:
the protocol prices its verifier at 25.5 gas per Keccak-f permutation, and at that rate this parameter set (829
permutations) would cost about 21,100. With the 92,000 the validation of a default account is over the 100,000
gas the public mempool allows (`MAX_VERIFY_GAS`): the transaction is valid, and is not relayed by the public
mempool. If the EIP's verifier moves to this parameter set, only what `LeanFrameAccount` is
deployed with changes; nothing of today's deployment does.

**What is tested, and what is not.** No client has this text of the EIP, and Foundry's EVM has none of its
instructions, so no frame transaction has run. The tests cover:

- `LeanSphincsProof`, for real: it is an ordinary contract. It accepts the reference signer's signatures, rejects
  everything else, agrees with upstream's verifier under fuzzing, and its code has no instruction the pure
  context of a PROOF frame forbids.
- `LeanFrameAccount`, with the instructions it executes (`TXPARAM`, `FRAMEPARAM`, `HASCLAIM`, `APPROVE`) answered by a
  model of the transaction ([test/frame/FrameModel.sol](test/frame/FrameModel.sol)); the PROOF frames of the model
  call the real verifiers, and a model of `SECP256K1_VERIFIER` written from the EIP.
- the 97 bytes of `FrameHelper`, run instruction by instruction by an interpreter in the tests, which checks that
  each call executes the right instruction with its operands in the EIP's order.
- outside a frame transaction, on the real code: `verifyFrame` reverts.

Not covered: the encoding of the transaction and its signature hash (there is no tool here to build one), gas
under the EIP's rules, and anything a client would do differently from the text.

## EOAs: delegation and EIP-7851

An account that exists already, an EOA, keeps its address, its balance and its history, and becomes the same
account as one the factory makes. Its steps, the first of which mainnet allows today:

| | how | after it |
|---|---|---|
| it delegates to `LeanAccount` and calls `initialize(signers)` on itself | one EIP-7702 transaction of its ECDSA key, to itself | the account has its signers (by default its own ECDSA key, then a leanSphincs key) and takes user operations |
| it delegates to `LeanFrameAccount` | an EIP-7702 authorization of its ECDSA key | the same signers, where they were; frame transactions too |
| `setSelfDelegate(delegate)` | a frame transaction signed by every signer | `SETSELFDELEGATE` of EIP-7851: the ECDSA key can no longer send a transaction or change the delegation, for ever |
| `removeSigner(ecdsaVerifier, address)` | a transaction signed by every signer | the ECDSA signature is no longer needed: the account is post-quantum only |

Until `setSelfDelegate`, the EOA's ECDSA key can still do everything alone by an ordinary transaction, whatever
the signers are: that is what EIP-7702 leaves it. `setSelfDelegate` takes that away. It runs only in a frame
transaction that proves the claim of every signer (it tests for them again), so the signers are shown to sign
before the ECDSA key goes, and an ordinary transaction of that key, which has no claims, cannot do it. After it,
the account still needs both signatures until it removes its ECDSA signer, like any other.

`setSelfDelegate` takes the address of the code to run from then on: `implementation()` to keep this code, or
other code, then or later, which is how such an account changes its code once it has no ECDSA key. It refuses an
address without code and one that is itself a delegation. In an account that is not a delegated EOA the
instruction halts, and the call reverts.

Nobody but the EOA gives it its signers: `initialize` is for the account itself, or for a proxy as it is made.

EIP-7851 and EIP-8141 are drafts, and no client has them. The tests ([test/frame/Delegation.t.sol](test/frame/Delegation.t.sol))
put a contract's code at an EOA's address, which is what a delegation looks like from inside, and answer the
instructions of `LeanFrameAccount` from the same model as for frame transactions; the model records what
`SETSELFDELEGATE` was asked. Not covered: the delegation itself and its `0xef0101` form, which are the protocol's.

## leanSphincs

The verifier and the reference signer are not copied here: [github.com/ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs)
is a submodule, `lib/lean-sphincs`, at `79f5ff35279a9925965e460dd00649b293465926` (its `main` on 2026-12-09). The
contracts import `lean-sphincs/LeanSphincs.sol`, which is `evm/src/LeanSphincs.sol` there, and the scripts import
`evm/sphincs.py`. Everything is compiled with upstream's settings (solc 0.8.33, via-IR, 1,000,000 optimizer runs,
Cancun), which make the verifier 11,582 bytes.

A test checks that the verifier's SHA-256 is the one upstream records for its measured gas (`evm/gas.json`) and
the one `yul/LeanSphincsProof.yul` was generated from,
`14f995ed9b5671a00c65781442a3e3b9907699c2b613ade9083929585a9beff0`. To move to another commit of upstream: check
it out in `lib/lean-sphincs`, and if the verifier changed, put its SHA-256 in `script/yul.py` and in that test, and
run `python3 script/yul.py`; `python3 script/kat.py --check` says whether the reference signer still gives the
signatures of `test/fixtures/kat.json`.

Upstream says of itself, at that commit: under audit, may change for security reasons, do not use in production.

The parameter set is `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`: 18-byte hashes, a hypertree of heights
18 + 5 + 5, FORS 16 x 10, WOTS+C with 36 chains of 16. The specification (`formal/Scheme/Spec.lean`) bounds the
signatures of one key: 340,000 for a key of the standard profile, 32,610,000 for the automated one. Every signed
user operation counts, whether it lands or not, and so does the proof of `addSigner`. The signer has no state to
keep.

## LeanBunkerAccount (Bunker Mode)

An ERC-4337 account of ECDSA keys that can each authenticate **one** committed user operation. It is not a post-quantum signature scheme, and it
is not quantum-safe: it is an intermediate mitigation for the time between now and a post-quantum account, for an
owner who does not want to wait for either. It is the account of
[Bunker Mode](https://github.com/yoavw/bunker_mode_account), which has the wallet, the recovery tooling and the
design documents; this repository has the contracts, and their tests. The account is **experimental and has not
been audited.**

Where `LeanAccount` authenticates with schemes that a quantum computer is not known to break (leanSphincs, together
with ECDSA by default), `LeanBunkerAccount` authenticates with plain ECDSA and limits what a broken key can do.
An ECDSA signature gives away the public key of its signer, and a sufficiently capable quantum adversary could derive
the private key from it. So the account lets a key authenticate at most one committed user operation: its
successful validation, in a transaction that commits, retires the key and authorises another. That is what the
contract enforces, with this code and this storage (an upgrade can change both). What it cannot enforce is that
the key is never used to sign again off chain: not reusing a signing key is the policy of the wallet, and the
permanent retirement is the part that is on chain.

**The keys.** `keys(address)` is one of three states, kept in ERC-7201 storage (`bunker.storage.Account`):

| state | | |
|---|---|---|
| 0 | eligible | never authorised, never retired |
| 1 | active | may sign a user operation |
| 2 | retired | permanently: it is never active again |

**Mandatory rotation.** The `callData` of every user operation is `rotateAndExecute(next, calls)`. In its
**validation**, once the signature is valid, the signer goes from 1 to 2 and `next` from 0 to 1. `next` is any
address that is in state 0: a new one for each operation, chosen by the owner, with no scheme to derive it and no
list fixed in advance. An operation whose `next` is zero, active or retired is refused (`SIG_VALIDATION_FAILED`),
and so is an operation of a key that is not active. The execution does not rotate again: it is the batch `calls`.

**Execution can fail, the rotation stays.** The rotation is made in validation, and the EntryPoint does not undo
the validation of an operation whose execution reverts. A key whose operation failed is retired all the same. This
holds as long as the transaction that carries the operation (`handleOps`) commits. If that transaction does not
(it reverts, it is replaced, it is never included), the rotation did not commit and the key is still active. The
signature may still be cryptographically valid, but whether the operation can be included later depends on the
state of the account then, its nonce and the other conditions of the EntryPoint. **Signing retires nothing: it is a
validation that succeeds in a transaction that commits that retires the key.**

**Several keys.** An account has any number of active keys, from `initialize` (at least one: typically a key
for every day and another, kept apart, for an emergency) and from `addKeys`. Their powers are the same. There is no
emergency key in the code, no owner, no admin and no guardian: a key that was kept unused can recover the account
only while it is active, and by an operation like any other, which rotates it too. A recovery
is an operation of that key whose `calls` retire the keys of the others (`retireKeys`), possibly keys that were
never authorised: from 0 to 2 forbids an address for good, and `addKeys` refuses it from then on.

`addKeys` and `retireKeys`, `execute` and `executeBatch`, `addSignedHash` and the upgrade are callable by the
account itself alone: that is, from inside an authenticated operation. Nobody, no key and not the EntryPoint,
calls them directly. They are undone with the execution when it reverts, which the rotation is not.

**Signatures.** 65 bytes of ECDSA, `r || s || v`, over the EntryPoint's `userOpHash` (EIP-712), `v` 27 or 28; or
over its EIP-191 `personal_sign` wrapping, with `v` 31 or 32 (Safe's convention, `v + 4`). A signature of
another length, of a high `s`, or of another `v` fails validation. The hash binds `next` and `calls`, as it binds
everything of the operation. An operation that is not a well-formed `rotateAndExecute` reverts in validation.

**ERC-1271** is by registered hash: `isValidSignature` is `0x1626ba7e` for a hash that the account registered by
`addSignedHash` (an authenticated operation), and `0xffffffff` for any other, whatever the signature is. It never
recovers a key from a signature: the key that signs a message off chain would be the key that signs only once.

**Funds and upgrades.** The account pays its prefund from its own balance when it has no deposit at the
EntryPoint, as `BaseAccount` does; `receive`, `addDeposit` and `getDeposit` are those of `SimpleAccount`. An account
made by the factory is a proxy (ERC-1967) to `LeanBunkerAccount`, which it can leave by itself, by
`upgradeToAndCall` (UUPS) in an authenticated operation. The new code may share the storage of the keys, and then
it keeps them. It also may do anything else: an upgrade is as strong as a key.

**The factory.** `LeanBunkerAccountFactory.createAccount(initialKeys, salt)` makes the proxy at `getAddress(initialKeys, salt)`
(CREATE2) and returns the account when it exists; the first user operation of an account may make it (`initCode`).
The initial keys are in the address. The factory has no owner and no privilege.

### What it does not do

- **An adversary that is fast enough wins.** The public key of a signer can be recovered from its signature from the
  moment the signature is exposed to any party that may be adversarial, a bundler (the one that will include it
  too), a mempool or a relay, and the key stays active until the rotation commits. An adversary that can derive
  the private key from it and use it before then, with an operation of its own that authorises a `next` of its
  choice, takes control of the account: it may then retire the other authorities with `retireKeys`, the
  emergency ones included. Bunker Mode shortens the exposure of a key to the time from the exposure of its signature to the
  commit, and to one use: it does not remove it. A private path to a builder reduces who sees the signature. This
  is the *signature-to-inclusion window*: Bunker Mode does not protect against an adversary that can derive and
  use a private key before the corresponding rotation commits.
- **An address says nothing about its public key.** State 0 means that this account never used the address. Its
  public key may be known already, for any signature the same key made elsewhere (another account, another chain,
  an EOA), and then authorising it makes a key that is exposed. The contract cannot check that: the wallet
  must, and generate the addresses it authorises so that they have signed nothing before.
- **Nothing prevents a lockout.** Retiring every active key, `next` included, leaves an account no one can use
  (`retireKeys` of all keys, or `initialize` with keys that are lost). The contract does not check, to stay
  small; the wallet must not build such operations.
- **Retired is retired.** A key that was retired by mistake, or in a recovery, is not given back; the address is
  forbidden for as long as this storage is used. The contract enforces that; that a key is not used to sign again
  is up to the wallet.
- **No emergency privilege.** An emergency key that has signed, or whose operation was seen before it committed, is
  as exposed as any other. It protects only as long as it was not used and no one has its private key.
- Nothing of `LeanAccount` that is about leanSphincs, lists of signers, `IVerifier` or frame transactions exists
  here, and an EOA must not delegate to this account (EIP-7702): `initialize` has no caller check, it is made safe
  by the proxy calling it as it is made, and an EOA's storage is empty.

The wallet, the recovery tooling, the hardware-wallet support and the design documents are not here:
[github.com/yoavw/bunker_mode_account](https://github.com/yoavw/bunker_mode_account). The contracts and tests of this
repository are those of the minimal implementation there (`SimpleBunkerModeAccount`, `BunkerAccountFactory`), renamed
and with no change of behaviour, nor of the storage.

## Tests

    forge test                 # 178 tests, a few seconds (4 skip, the ERC-7562 trace: see below)
    forge test --match-contract LeanBunkerAccountErc7562Test -vvv   # those four, which need the tracer
    forge test --isolate -vv   # the same, each call a transaction: prints the gas below (the same 4 skip)
    python3 script/kat.py --check   # the reference signatures are what the reference signer gives (2 minutes)
    python3 script/yul.py --check   # the Yul code and its compiled form are what the script writes (needs solc 0.8.33)
    python3 script/e2e.py           # real user operations on a live chain: see its first lines, and Sepolia below

Clone with `--recurse-submodules` (forge-std v1.15.0, account-abstraction v0.9.0, openzeppelin-contracts v5.5.0,
lean-sphincs).

ECDSA is signed by Foundry's cheatcode. Two signers sign leanSphincs:

- `lib/lean-sphincs/evm/sphincs.py`, upstream's reference signer. `script/kat.py` signs three hashes with it
  under two keys of the standard profile, into [test/fixtures/kat.json](test/fixtures/kat.json); the tests have
  the verifiers and the accounts accept each.
- [test/utils/LeanSphincsSigner.sol](test/utils/LeanSphincsSigner.sol), a signer in Solidity written for these
  tests, so that they sign the hash of a real user operation inside `forge test` and send it through
  `EntryPoint.handleOps`. It follows the specification for everything a verifier sees, and derives its secrets
  with Keccak-256 where the specification uses SHAKE256: its signatures are valid, its keys are not those of the
  specification for the same seed. Test only.

[test/LeanAccount.t.sol](test/LeanAccount.t.sol), under a real EntryPoint v0.9: the factory (predicted address,
idempotent, one account per list, refused lists); the default account (deployment by `initCode`, `execute`,
`executeBatch`; refused: a signature missing, of another key, in the other order, one too many, a changed
operation, a replay, another EntryPoint); dropping ECDSA, an account without ECDSA from the start, adding a
signer, rotating the leanSphincs key, the order after a removal; what `addSigner` and `removeSigner` refuse, and
from whom; the account changing its code, and what that refuses; malformed and random signatures, which fail
without a revert.
[test/Verifiers.t.sol](test/Verifiers.t.sol): the two verifiers alone; that the code run in
the validation of a user operation has none of the instructions ERC-7562 forbids there, and that only the
accounts have storage. [test/frame/](test/frame): see [Frame transactions](#frame-transactions-eip-8141).

[test/bunker/](test/bunker), for [LeanBunkerAccount](#leanbunkeraccount-bunker-mode), under a real EntryPoint v0.9,
with ECDSA signed by Foundry's cheatcode over the EntryPoint's own `getUserOpHash`; nothing needs npm or the wallet:

- [LeanBunkerAccount.t.sol](test/bunker/LeanBunkerAccount.t.sol): the factory (predicted address, idempotent,
  commits to the keys) and `initialize` (never twice, not the implementation); an account made by `initCode`, with
  the prefund paid from its balance and no deposit; the rotation (the signer retired, `next` active, a chain of
  rotations, the old signature dead); the rotation after an execution that reverts, runs out of gas or fails midway
  in a batch, and its rollback with a bundle that reverts; EIP-712 and EIP-191 signatures, and every variant refused;
  what the hash binds (`next`, `calls`, each gas field, the account, the chain, the EntryPoint); a malformed
  `callData`; a `next` that is active, retired or zero; `retireKeys` and `addKeys` (every state change, events,
  self only, rolled back with a reverted execution, a recovery by an unused key, two keys with their own nonce
  lanes); ERC-1271; the upgrade (self only, the keys and hashes kept, a target that is not an implementation);
  tokens and ether; the deposit, withdrawn; the storage namespace.
- [LeanBunkerAccountFuzz.t.sol](test/bunker/LeanBunkerAccountFuzz.t.sol) (1,024 runs each): random signatures and
  calldata never change a state; one flipped byte of a signature or of the calldata invalidates it; the decoding
  of validation is the standard ABI decoding; the chain is bound.
  [LeanBunkerAccountInvariant.t.sol](test/bunker/LeanBunkerAccountInvariant.t.sol): random attempts against a model
  of the rules (retired is terminal, a refusal changes nothing, a rotation keeps the number of active keys).
- [LeanBunkerAccountErc7562.t.sol](test/bunker/LeanBunkerAccountErc7562.t.sol): an opcode trace of
  `validateUserOp` through the proxy, checked against the account's rules of ERC-7562, with a negative control; and
  the storage it touches. This is not a run through a bundler. The trace needs Foundry's tracer, which only
  `-vvv` starts: a plain `forge test` skips these four tests (and the other 174 of the 178 run). `forge test
  --match-contract LeanBunkerAccountErc7562Test -vvv` runs them, and completes the coverage.
- [LeanBunkerAccountVectors.t.sol](test/bunker/LeanBunkerAccountVectors.t.sol) and
  [UserOpHashVectors.t.sol](test/bunker/UserOpHashVectors.t.sol): static vectors in
  [test/fixtures/bunker](test/fixtures/bunker), made by the wallet code of
  [Bunker Mode](https://github.com/yoavw/bunker_mode_account) and re-derived independently there: the `userOpHash`
  of each is the EntryPoint's, and the account gives the outcome expected of it.
- [DeployBunker.t.sol](test/bunker/DeployBunker.t.sol): `script/DeployBunker.s.sol`: the addresses, a second run that
  deploys nothing, a run that resumes, a chain without an EntryPoint.
- [LeanBunkerAccountGas.t.sol](test/bunker/LeanBunkerAccountGas.t.sol): the gas below.

## Gas

User operations, measured by `forge test --isolate -vv`: a bundle of one user operation as one transaction (the
21,000 and the calldata included; Cancun rules, no paymaster).

| | gas | calldata |
|---|---|---|
| default account, one call | 371,309 | 6,468 bytes, about 95,400 gas of it |
| default account, one payment (to a new address) | 380,466 | 6,436 bytes, about 95,200 gas of it |
| default account, made by `initCode`, and one payment | 636,043 | 6,884 bytes, about 98,500 gas of it |
| account without ECDSA, one payment | 307,641 | 6,372 bytes, about 94,100 gas of it |

`validateUserOp` alone, called warm (`forge test -vv`, no `--isolate`): about 95,700 gas with both signers,
89,700 with leanSphincs alone. Upstream measures the verifier's own call at 82,109 gas at most (`evm/gas.json` at
the pinned commit). `LeanSphincsProof`, the verifier of PROOF frames, takes 92,000: it is the same assembly
compiled as Yul alone, where the compiler does not inline the chains as it does in the Solidity build (and is
5,555 bytes for it, against 11,582).

A bundler that estimates the verification gas with a dummy signature will find too little: leanSphincs stops at
the first check that fails. Set `verificationGasLimit` from the figures above.

### LeanBunkerAccount

The same measure (`forge test --isolate -vv`, [test/bunker/LeanBunkerAccountGas.t.sol](test/bunker/LeanBunkerAccountGas.t.sol)):
a bundle of one user operation as one transaction, the 21,000 and the calldata included, Cancun rules, no
paymaster, the account holding 10 ether, a payment of 1 ether to an address that is new, the first operation of
the account. One ECDSA signature of 65 bytes, and a `next`, in place of 5,715 bytes of signatures.

| | gas | calldata |
|---|---|---|
| one call (an increment of a counter) | 174,534 | 964 bytes, about 5,900 gas of it |
| one payment (to a new address) | 183,805 | 932 bytes, about 5,800 gas of it |
| account made by `initCode`, and one payment | 394,968 | 1,124 bytes, about 7,200 gas of it |
| the rotation alone (`calls` empty) | 146,955 | 772 bytes, about 4,600 gas of it |
| a rotation and `addKeys` of one key | 175,031 | 1,060 bytes, about 6,400 gas of it |
| a rotation and `retireKeys` of one key that was never used | 150,259 | 1,060 bytes, about 6,400 gas of it |
| a rotation and `addSignedHash` | 149,577 | 996 bytes, about 6,500 gas of it |

`validateUserOp` alone, of a rotation that succeeds: about 66,000 gas (the two writes of the rotation included), and
38,300 for a well-formed signature of a key that is not active, which writes nothing: **a bundler that estimates
the verification gas with a dummy signature will find too little here too.** The rotation costs about 30,000 gas more
than the same payment from account-abstraction's `SimpleAccount`, in the same test. The recovery of 1, 4 and 16
keys that were never used (`retireKeys`, execution gas) is in the test: 150,081, 222,722 and 513,242 gas as a whole.

Deployment, as `script/DeployBunker.s.sol` does it (the deterministic deployer, on a local Foundry node: the gas
of the two transactions): the implementation 1,883,862 gas (8,388 bytes of code) and the factory 484,987 (1,975
bytes). Not measured on Sepolia (EIP-8037) or on mainnet.

## Deployment

    forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY

It deploys what an account of today needs, and nothing of frame transactions: leanSphincs, the two verifiers,
`LeanAccount` and its factory, through the deterministic CREATE2 deployer: the same addresses on every chain, as
long as the code is the same, and nothing is deployed twice. `ENTRY_POINT` is the ERC-4337 EntryPoint (default:
v0.9, `0x433709009B8330FDa32311DF1C2AFA402eD8D009`).

    forge script script/DeployBunker.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY

`script/DeployBunker.s.sol` is the same for `LeanBunkerAccount`: the implementation (it has the EntryPoint, `ENTRY_POINT`,
default v0.9, as an immutable) and `LeanBunkerAccountFactory` (which makes proxies to the implementation it
is given, and does not make one), by CREATE2 from the deterministic deployer with a zero salt. It is a script of
its own, and `Deploy.s.sol` does not deploy it. Nothing of `LeanBunkerAccount` is deployed on any network yet. What the script trusts:

- An `ENTRY_POINT` other than the default is the EntryPoint of every account made from that implementation, for good
  (an immutable): it must be a compatible, trusted EntryPoint v0.9 implementation. The script only checks that there is code
  at the address.
- The deterministic deployer must be at `0x4e59b44847b379578588920cA78FbF26c0B4956C` and do what it does on
  mainnet. The script checks the result, not the deployer.
- The same addresses on two chains need the same init code (the same compiler, settings and sources), the same
  inputs (the EntryPoint) and a deployer that behaves the same.

`script/DeployFrames.s.sol` is for a chain that has EIP-8141, a devnet today: it deploys `LeanSphincsProof` and
`LeanFrameAccount` for the accounts of a factory (`FACTORY`), which then upgrade or delegate to it.

Sepolia now charges for new code by the byte (EIP-8037: 1,530 gas of state gas a byte), several times what Cancun
does, and `forge script` (1.5.1) sizes its gas limits with Cancun's rules, so its transactions run out of gas
there: give `--gas-estimate-multiplier` enough for the node's estimates. Those were, on 2026-12-10:

| | code | Sepolia (EIP-8037) | mainnet |
|---|---|---|---|
| LeanSphincs | 11,582 bytes | 18,335,961 | 2,525,084 |
| LeanSphincsVerifier | 1,210 | 2,121,850 | 326,165 |
| EcdsaVerifier | 908 | 1,642,781 | 252,546 |
| LeanAccount | 10,282 | 16,359,564 | 2,305,375 |
| LeanAccountFactory | 3,944 | 6,425,045 | 933,881 |
| LeanSphincsProof (frames) | 5,555 | 8,799,897 | 1,275,330 |
| LeanFrameAccount (frames) | 12,693 | 20,499,111 | 2,889,556 |

The first five are `script/Deploy.s.sol`: 44.9 million gas on Sepolia, 6.3 million on mainnet. These are the
nodes' estimates (`eth_estimateGas`) of each transaction, except LeanSphincsProof on Sepolia, which is there
already with the same code: its figure is the gas its deployment used.

A gas limit above 16,777,216 is allowed: under EIP-8037 that limit of a transaction (EIP-7825) is on its execution
gas, and what it pays for new state comes on top. The deployment of LeanSphincs on Sepolia used 18,047,162 gas.

### Sepolia

What is on Sepolia is an earlier version, in which an account was a fixed proxy that could not change its code.
This version is not deployed yet.

Deployed on 2026-12-09 from commit `5c72479`, where the code on chain was the local build's, byte for byte (compared
for LeanSphincs and LeanSphincsProof; by size for the others). The sources are not verified on an explorer.

Since then the account has changed, and the verifier is imported from the submodule and no longer from a copy
in `src/`: LeanSphincs has the same instructions, but the compiler ends a contract's code with a 32-byte hash of
its build description, which names paths and import remappings, so its build differs from the one on Sepolia in
those 32 bytes. LeanSphincsProof, which has no such hash, is the same. The deployment script derives addresses
from the code, so it would deploy everything else again, at other addresses.

| | address | gas used |
|---|---|---|
| LeanSphincs | [`0xD0237edcDc5F99411A6DD1bAaA3b0Cb698b6ce0e`](https://sepolia.etherscan.io/address/0xD0237edcDc5F99411A6DD1bAaA3b0Cb698b6ce0e) | 18,047,162 |
| LeanSphincsProof | [`0x160746835CA2A7e90ce989c79440b67aDF946c13`](https://sepolia.etherscan.io/address/0x160746835CA2A7e90ce989c79440b67aDF946c13) | 8,799,897 |
| LeanSphincsVerifier | [`0x25b4F714E7109BaEA9Dd4859E925F8B8b23cCC3e`](https://sepolia.etherscan.io/address/0x25b4F714E7109BaEA9Dd4859E925F8B8b23cCC3e) | 2,744,943 |
| EcdsaVerifier | [`0xBB7eF5d350938c119905E9E445A44a174EcB22e3`](https://sepolia.etherscan.io/address/0xBB7eF5d350938c119905E9E445A44a174EcB22e3) | 2,115,772 |
| LeanAccount | [`0xDEA484aE9ADee7c328438e3921517a81cEC21d48`](https://sepolia.etherscan.io/address/0xDEA484aE9ADee7c328438e3921517a81cEC21d48) | 13,327,805 |
| LeanAccountFactory | [`0x73a4066ee4ace5B85cfbC81aEB8B92BA8005F96a`](https://sepolia.etherscan.io/address/0x73a4066ee4ace5B85cfbC81aEB8B92BA8005F96a) | 5,266,887 |
| LeanFrameAccount | [`0xD7D257266A69C532caB2740008180516D2C03a61`](https://sepolia.etherscan.io/address/0xD7D257266A69C532caB2740008180516D2C03a61) | 15,586,003 |
| LeanAccountFactory, of LeanFrameAccount | [`0x6364e8A0CCa9e57E2A4969860A709A15744755Ad`](https://sepolia.etherscan.io/address/0x6364e8A0CCa9e57E2A4969860A709A15744755Ad) | 5,266,875 |

**User operations.** [script/e2e.py](script/e2e.py) ran the life of a default account there, three times, with
the EntryPoint v0.9 and upstream's reference signer. The third account,
[`0x57204273D6EA635A5F960Acdf46b435393cD6184`](https://sepolia.etherscan.io/address/0x57204273D6EA635A5F960Acdf46b435393cD6184), had its four user operations accepted and included by a
public bundler (Candide's), each a bundle of one:

| | signatures | transaction | gas of the transaction |
|---|---|---|---|
| the account made by `initCode`, and a payment | ECDSA and leanSphincs | `0xdd27d608c6fbab06e02474a9a52a057e94e5d470e4e1e3ef362c56962980d757` | 1,375,637 |
| a payment | ECDSA and leanSphincs | `0x164f701cd1f7198599aa27c4a5f33f344d92f79acfd457a9f6d1e246e5db30da` | 426,904 |
| the ECDSA signer removed | ECDSA and leanSphincs | `0xbf7b2ecded01193f0e81e3279620d021c991cf8dc92ddec1a543f07ffd927049` | 550,418 |
| a payment | leanSphincs alone | `0x34493108e763efbfa0dd8f438e97d448dba1b113d7b681b937653339a83617b0` | 422,808 |

These are Sepolia's prices. A payment there costs what its calldata costs at the floor of 64 gas a byte, and
nothing more: 426,904 is 15,000 and 64 times the 6,436 bytes of the bundler's `handleOps`, and 422,808 the same
with 6,372 bytes. The verification, about 96,000 gas, is inside that floor. New storage is charged by the byte
(EIP-8037): making the account writes its signers, and removing the first signer rewrites the second in its
place. The bundler asked for 372,409 of `preVerificationGas` for the first operation; removing a signer ran out of
gas with a `callGasLimit` of 300,000 and passed with 1,000,000.
The first two accounts (`0x21E3A00dEe163724102F2Ed856Bc3Ae4aE50Ef6F`, `0xafcF06CC7146656603b188beDA386883CdA80C3B`)
did the same without the plain payment with both signatures; the first operation of the first was sent by a
direct call of `handleOps`, before the script gave the bundler enough `preVerificationGas`.

No frame transaction has been sent: Sepolia has no EIP-8141.

The first version of the account (commit `25d6c24`: one leanSphincs key in the code of each account, no ECDSA) is
there too: an earlier verifier (upstream's `43aca8f`) at `0x04FA426Ffb1c0c99810E087dbc11d67BE7F3363d`, and its factory at
`0xf209626622AD4B7c9f1f9d31D71d6B77a7afE301`. No account was made with it.

## License

MIT: see [LICENSE](LICENSE). `lib/lean-sphincs` is upstream's repository, under its own licences (MIT or
Apache-2.0); `yul/LeanSphincsProof.yul` is generated from its verifier.
