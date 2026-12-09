# leanAccount

An account with a list of signers, for ERC-4337 user operations and for EIP-8141 frame transactions. By default it
has two signers, an ECDSA key and a [leanSphincs](https://github.com/ethereum/lean-sphincs) key, and needs both.
The ECDSA signer can be removed, which leaves a post-quantum account, and any other scheme can be plugged in.

| File | |
|---|---|
| [src/LeanAccount.sol](src/LeanAccount.sol) | the account: its signers, the validation of user operations, `BaseAccount` (account-abstraction v0.9) for the rest |
| [src/frame/LeanFrameAccount.sol](src/frame/LeanFrameAccount.sol) | the same account, and the validation of frame transactions |
| [src/IVerifier.sol](src/IVerifier.sol) | what a signature scheme is to an account |
| [src/verifiers/EcdsaVerifier.sol](src/verifiers/EcdsaVerifier.sol) | ECDSA, secp256k1 |
| [src/verifiers/LeanSphincsVerifier.sol](src/verifiers/LeanSphincsVerifier.sol) | leanSphincs, over upstream's verifier |
| [src/LeanSphincs.sol](src/LeanSphincs.sol) | upstream's verifier, unchanged |
| [yul/LeanSphincsProof.yul](yul/LeanSphincsProof.yul) | the same verifier, for the PROOF frames of EIP-8141 (generated) |
| [yul/FrameHelper.yul](yul/FrameHelper.yul) | the instructions of EIP-8141 the frame account executes |
| [src/LeanAccountFactory.sol](src/LeanAccountFactory.sol) | makes the account of a list of signers (CREATE2) |
| [script/Deploy.s.sol](script/Deploy.s.sol) | deploys all of it |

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
- **Another scheme** is a contract with the three functions of `IVerifier` and no state: `isKey(key)`,
  `verify(key, hash, signature)`, and `frameClaim(key)`, which names its verifier in frame transactions. One
  deployment serves every account.

`proof` is a signature of `account.addSignerHash(verifier, key)` under the key to add (an EIP-712 hash:
`AddSigner(address verifier,bytes key)`, domain `LeanAccount` version `1`, this chain, this account). Since every
signer must sign every operation, a signer whose signatures never verify would lock the account for good; the
proof shows that this key signs with this verifier before it is added.

### What an account is

A minimal proxy (ERC-1167, 45 bytes) to `LeanAccount`, made and given its signers by the factory in one
transaction. It cannot be upgraded. Its signers are in its own storage; the verifiers and the factory have none.
`execute` and `executeBatch` are `BaseAccount`'s, open to the EntryPoint only. The account receives ETH (a
`transfer` of 2,300 gas does not reach a proxy), ERC-721 and ERC-1155.

Left out: ERC-1271 (`isValidSignature`), thresholds (k of n signers), recovery. Losing any one key of the list
loses the account.

Do not sign anything else with a key of an account: a signature of any 32 bytes is a signature of the user
operation with that hash.

## Frame transactions (EIP-8141)

`LeanFrameAccount` is `LeanAccount` with one more entry point, `verifyFrame()`. It adds no storage: the signers
are the same, and the account still validates user operations. The rule is the same too: every signer.

It is written against the EIP as it is on ethereum/EIPs master at `d44d2fd4` (2026-12-07). Since `7188434f`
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
for a user operation. `verifyFrame` asks each signer's `IVerifier` for its claim (`frameClaim`), requires all of
them on the signature hash, and approves what the frame's flags allow: execution, payment, or both. With flags 1
the account pays for another sender's transaction, on the claims of its own signers.

The signers change as before, by a call of the account to itself: a `SENDER` frame whose target is the account,
with `removeSigner` or `addSigner` as its data. Dropping ECDSA is the same call as in a user operation.

**Which leanSphincs.** The EIP has a leanSPHINCS verifier of its own (`LEANSPHINCS_VERIFIER`, `0x81a3`), but for
another parameter set: EthLib's, 16-byte hashes and 7,740-byte signatures. This account uses the parameter set
of ethereum/lean-sphincs only, so its PROOF frame names a contract, `LeanSphincsProof`. A verifier of PROOF frames
may call no other contract and rejects by reverting, where `src/LeanSphincs.sol` takes ABI arguments and returns
false; so `LeanSphincsProof` is that file's assembly, copied by `script/yul.py`, with another input and a revert
in the place of each rejection. The tests compare the two on the same signatures.

What that costs today: the contract runs in the EVM, 86,000 gas a verification, against 13,200 for the
protocol's own verifier of the other parameter set, about 6.5 times. The difference is the EVM, not the scheme:
the protocol prices its verifier at 25.5 gas per Keccak-f permutation, and at that rate this parameter set (829
permutations) would cost about 21,100. With the 86,000 the validation of a default account is over the 100,000
gas the public mempool allows (`MAX_VERIFY_GAS`): the transaction is valid, and is not relayed by the public
mempool. If the EIP's verifier moves to this parameter set, only `LeanSphincsVerifier.frameClaim` changes, in a
new deployment of that one contract; the account does not.

**What is tested, and what is not.** No client has this text of the EIP, and Foundry's EVM has none of its
instructions, so no frame transaction has run. The tests cover:

- `LeanSphincsProof`, for real: it is an ordinary contract. It accepts the reference signer's signatures, rejects
  everything else, agrees with `src/LeanSphincs.sol` under fuzzing, and its code has no instruction the pure
  context of a PROOF frame forbids.
- `LeanFrameAccount`, with the three instructions it executes (`TXPARAM`, `HASCLAIM`, `APPROVE`) answered by a
  model of the transaction ([test/frame/FrameModel.sol](test/frame/FrameModel.sol)); the PROOF frames of the model
  call the real verifiers, and a model of `SECP256K1_VERIFIER` written from the EIP.
- the 81 bytes of `FrameHelper`, run instruction by instruction by an interpreter in the tests, which checks that
  each call executes the right instruction with its operands in the EIP's order.
- outside a frame transaction, on the real code: `verifyFrame` reverts.

Not covered: the encoding of the transaction and its signature hash (there is no tool here to build one), gas
under the EIP's rules, and anything a client would do differently from the text.

## leanSphincs

`src/LeanSphincs.sol` is `evm/src/LeanSphincs.sol` of github.com/ethereum/lean-sphincs at
`43aca8f8c6ef488fd64a145f3f58e9a55833702d`, byte for byte: a test checks its SHA-256,
`48fb924fb3f10990d806cce451a58908f32fcb9cd179ba8b084c0aace871bead`, the one upstream records in `evm/gas.json`.
It is compiled with upstream's settings (solc 0.8.33, via-IR, 1,000,000 optimizer runs, Cancun). The other
contracts are compiled for size (200 runs): `foundry.toml` says why and how.

The parameter set is `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`: 18-byte hashes, a hypertree of heights
18 + 5 + 5, FORS 16 x 10, WOTS+C with 36 chains of 16. At the pinned commit the Lean specification
(`formal/Scheme/Spec.lean`) is still on the previous parameter set; it is on this one from `64944f8`, two commits
later (merged as `898685d`), where the verifier and the reference signer are the same files. It bounds the
signatures of one key: 287,700 for a key of the standard profile, 29,040,000 for the automated one. Every signed
user operation counts, whether it lands or not, and so does the proof of `addSigner`. The signer has no state to
keep.

## Tests

    forge test                 # 69 tests, a few seconds
    forge test --isolate -vv   # the same, each call a transaction: prints the gas below
    python3 script/kat.py --check   # the reference signatures are what the reference signer gives (2 minutes)
    python3 script/yul.py --check   # the Yul code and its compiled form are what the script writes (needs solc 0.8.33)

Clone with `--recurse-submodules` (forge-std v1.15.0, account-abstraction v0.9.0, openzeppelin-contracts v5.5.0).

ECDSA is signed by Foundry's cheatcode. Two signers sign leanSphincs:

- [script/sphincs.py](script/sphincs.py), upstream's reference signer (`evm/sphincs.py` at the same commit,
  unchanged). `script/kat.py` signs three hashes with it under two keys of the standard profile, into
  [test/fixtures/kat.json](test/fixtures/kat.json); the tests have the verifiers and the accounts accept each.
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
from whom; malformed and random signatures, which fail without a revert.
[test/Verifiers.t.sol](test/Verifiers.t.sol): the two verifiers alone, their frame claims; that the code run in
the validation of a user operation has none of the instructions ERC-7562 forbids there, and that only the
accounts have storage. [test/frame/](test/frame): see [Frame transactions](#frame-transactions-eip-8141).

## Gas

User operations, measured by `forge test --isolate -vv`: a bundle of one user operation as one transaction (the
21,000 and the calldata included; Cancun rules, no paymaster).

| | gas | calldata |
|---|---|---|
| default account, one call | 370,262 | 6,468 bytes, about 95,300 gas of it |
| default account, made by `initCode`, and one payment | 593,869 | 6,884 bytes, about 98,500 gas of it |
| account without ECDSA, one payment | 306,624 | 6,372 bytes, about 94,000 gas of it |

`validateUserOp` alone, called warm (`forge test -vv`, no `--isolate`): about 96,000 gas with both signers,
89,900 with leanSphincs alone. Upstream measures the verifier's own call at 84,719 gas at most (`evm/gas.json` at
the pinned commit, the verifier's address cold; 82,219 warm, measured one commit later on the same file).
`LeanSphincsProof`, the verifier of PROOF frames, takes 86,000.

A bundler that estimates the verification gas with a dummy signature will find too little: leanSphincs stops at
the first check that fails. Set `verificationGasLimit` from the figures above.

## Deployment

    forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY

It deploys leanSphincs and `LeanSphincsProof`, the two verifiers, and two codes of accounts with a factory each,
`LeanAccount` and `LeanFrameAccount`, through the deterministic CREATE2 deployer: the same addresses on every
chain, as long as the code is the same, and nothing is deployed twice. `ENTRY_POINT` is the ERC-4337 EntryPoint
(default: v0.9, `0x433709009B8330FDa32311DF1C2AFA402eD8D009`); `SECP256K1_VERIFIER` the protocol's ECDSA verifier
for PROOF frames (default: `0x81a1`, a provisional address in the EIP, read only in frame transactions).

Sepolia now charges several times more for new code than Cancun, and `forge script` (1.5.1) sizes its gas limits
with Cancun's rules, so its transactions run out of gas there. The node's estimates, on 2026-12-09: 11,482,338 gas
for `LeanFrameAccount` (6,960 bytes), 9,897,806 for `LeanAccount`, 8,567,930 for `LeanSphincsProof`. Give
`--gas-estimate-multiplier` enough for those, and no more than the 16,777,216 a transaction may take.

### Sepolia

Of this version, only leanSphincs is deployed: it has not changed. No chain with EIP-8141 has been deployed to.

| | address | |
|---|---|---|
| LeanSphincs | [`0x04FA426Ffb1c0c99810E087dbc11d67BE7F3363d`](https://sepolia.etherscan.io/address/0x04FA426Ffb1c0c99810E087dbc11d67BE7F3363d) | 2026-12-09, transaction `0x01fac0ef37033080ee95095988d3de2133206e37042dd3b2701182bb623032b0` |

The code on chain is the local build's, byte for byte, and it accepts a vector of `test/fixtures/kat.json`. The
sources are not verified on an explorer.

The first version of the account (commit `25d6c24`: one leanSphincs key in the code of each account, no ECDSA) has
its factory at `0xf209626622AD4B7c9f1f9d31D71d6B77a7afE301`
(`0x5524a1d63ab6ada01c2b1a5910a2a5dab8050406503b179b1e9aa11c9f29d2d7`). No account was made with it.

## License

MIT: see [LICENSE](LICENSE). `src/LeanSphincs.sol` and `script/sphincs.py` are from ethereum/lean-sphincs, which
is licensed MIT or Apache-2.0: they are used here under MIT, and their notice is
[licenses/lean-sphincs-LICENSE-MIT](licenses/lean-sphincs-LICENSE-MIT).
