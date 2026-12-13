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
| [src/frame/LeanFrameOnlyAccount.sol](src/frame/LeanFrameOnlyAccount.sol) | later: the frame part alone, without ERC-4337, [see below](#frame-transactions-only) |
| [yul/LeanSphincsProof.yul](yul/LeanSphincsProof.yul) | later: the same verifier, for the PROOF frames of EIP-8141 (generated) |
| [yul/FrameHelper.yul](yul/FrameHelper.yul) | later: the instructions of EIP-8141 and EIP-7851 the account executes |
| [script/DeployFrames.s.sol](script/DeployFrames.s.sol) | later: deploys those, on a chain that has the two EIPs |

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

### Frame transactions only

`LeanFrameOnlyAccount` is the part of `LeanFrameAccount` that frame transactions need, for a chain that has them
and an account that wants nothing else. It is not a `LeanAccount`: it has no user operations, no EntryPoint, no
`execute`, no proxy and no upgrade. An EOA delegates to it.

It is written for an EVM that has frame transactions, and uses the instructions of EIP-8141 and EIP-7851 as if
Solidity had them: `hasclaim`, `txparam`, `frameparam`, `approve` and `setselfdelegate` are declared without a
body, each standing for the instruction of its name. There is no helper and no DELEGATECALL, and what the
account does is read directly. The price is that the contract is abstract: it cannot be deployed until a compiler
emits those instructions, and the tests run it with them answered by the model.

The file imports nothing, so it is read alone, with no ERC-4337 code behind it. What it has in common with the
rest is written again in it: the type of a signer, the call of `IFrameVerifier` and the answers to token
transfers. A test holds each of these to the original.

What it keeps is what makes it the same account:

- the signers, of the same type at the same location, so either code finds what the other wrote;
- the rule, every signer, and the claims (`frameClaim`): those of the two schemes it is deployed with, and for
  another scheme the one its verifier names (`IFrameVerifier`);
- `verifyFrame()`, so a frame transaction of one is a frame transaction of the other;
- `setSelfDelegate(delegate)`, by which it leaves for `LeanFrameAccount` or any other code;
- `signers()`, `implementation()`, and receiving ETH, ERC-721 and ERC-1155.

The signers are given once, by `initialize`, and do not change: there is no `addSigner` and no `removeSigner`.
An account that wants other signers, or to drop its ECDSA signer, delegates to `LeanFrameAccount` first. The
signers it starts with can be of any scheme whose verifier names a claim.

An account of `LeanFrameAccount` that comes here keeps its signers, unchecked: if one of them was given under
other verifiers than this code is deployed with, and its verifier names no claim, nothing validates any more. To
come safely, the `SENDER` frame with `setSelfDelegate(LeanFrameOnlyAccount)` is followed, in one atomic batch,
by a `SENDER` frame with `setSelfDelegate(implementation())`: it runs in the new code, which tests the claims of
its signers, and a failure undoes the first. In the other direction, an account leaves only for code that has
`SETSELFDELEGATE` itself (`LeanFrameAccount`, not `LeanAccount`), or it never changes its code again.

`initialize` is stricter than `LeanAccount`'s: it is a call of the account to itself in a frame transaction that
proves the claim of every signer it gives. An EOA without code comes here by the set-delegate operation of
EIP-8141, which ends its ECDSA key at once; no `setSelfDelegate` follows at which the signers would be shown to
sign. The transaction of an EOA that becomes this account:

| frame | mode | target | data |
|---|---|---|---|
| 0 | PROOF | `SECP256K1_VERIFIER` | the claim of the EOA's ECDSA key |
| 1 | PROOF | `LeanSphincsProof` | the claim of the leanSphincs key |
| 2 | VERIFY | the account | none: the default code approves on the ECDSA claim |
| 3 | SENDER | the account | the set-delegate operation, to `LeanFrameOnlyAccount` |
| 4 | SENDER | the account | `initialize(signers)` |

Frames 3 and 4 are one atomic batch: an account delegated and left without signers would be lost. If the
account has signers from an earlier delegation to `LeanAccount`, `initialize` reverts and the batch is undone.

With the default signers, frame 4 and every later transaction need the secp256k1 claim of an account whose
ECDSA key the protocol has disabled. `HASCLAIM` does not look at the account's code, so the claim holds; the EIP
advises a wallet not to depend on it. `LeanFrameAccount` after `setSelfDelegate` is in the same position.

[test/frame/FrameOnly.t.sol](test/frame/FrameOnly.t.sol) runs it on the same model as `LeanFrameAccount`; the
default code and the set-delegate operation are the protocol's and are not modelled.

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

## Tests

    forge test                 # 84 tests, a few seconds
    forge test --isolate -vv   # the same, each call a transaction: prints the gas below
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

## Deployment

    forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY

It deploys what an account of today needs, and nothing of frame transactions: leanSphincs, the two verifiers,
`LeanAccount` and its factory, through the deterministic CREATE2 deployer: the same addresses on every chain, as
long as the code is the same, and nothing is deployed twice. `ENTRY_POINT` is the ERC-4337 EntryPoint (default:
v0.9, `0x433709009B8330FDa32311DF1C2AFA402eD8D009`).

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
