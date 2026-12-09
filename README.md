# leanAccount

An ERC-4337 account with one key, a [leanSphincs](https://github.com/ethereum/lean-sphincs) public key. No ECDSA
key, no storage, no upgrade, no key rotation.

| File | |
|---|---|
| [src/LeanAccount.sol](src/LeanAccount.sol) | the account, 65 lines over `BaseAccount` (account-abstraction v0.9) |
| [src/LeanAccountFactory.sol](src/LeanAccountFactory.sol) | CREATE2 factory, one account per key |
| [src/LeanSphincs.sol](src/LeanSphincs.sol) | the verifier, upstream's file unchanged |
| [script/Deploy.s.sol](script/Deploy.s.sol) | deploys the verifier and the factory |
| [test/LeanAccount.t.sol](test/LeanAccount.t.sol) | the tests, under a real EntryPoint v0.9 |

## The account

A user operation is valid when its `signature` is a leanSphincs signature (5,646 bytes, nothing around it) of the
36-byte message

    userOpHash || 0x00000000

under the account's public key. `userOpHash` is the EntryPoint's (EIP-712: it binds the account, the EntryPoint
and the chain). leanSphincs signs messages of exactly 36 bytes; the last four are zero here.

The public key is 36 bytes, `pkSeed || pkRoot`, 18 bytes each (`P` and `root` in the specification). Both are
`bytes18` everywhere in the ABI, so a word with anything after its 18 bytes is refused at the call.

The key, the verifier and the EntryPoint are immutables: they are part of the account's code, and so of its
address. Validation is one `staticcall` to the verifier. A bad signature of any length returns
`SIG_VALIDATION_FAILED` and does not revert. `execute` and `executeBatch` are `BaseAccount`'s, open to the
EntryPoint only. The account receives ETH, ERC-721 and ERC-1155.

    account = factory.createAccount(pkSeed, pkRoot)      // or as initCode of the first user operation
    address = factory.getAddress(pkSeed, pkRoot)         // before it is deployed

What it leaves out, each a choice to revisit if you want it:

- **Key rotation.** The key is immutable: a new key is a new account. Storage would cost two cold reads per
  operation (the key is 36 bytes, more than a slot).
- **A second, ECDSA key** (the SPHINCs- accounts are hybrid). This account is post-quantum only.
- **ERC-1271** (`isValidSignature`), upgrades, a salt for several accounts per key.

Do not sign anything else with the key of an account: a signature of any 32 bytes followed by four zero bytes is a
signature of the user operation with that hash.

## The verifier

`src/LeanSphincs.sol` is `evm/src/LeanSphincs.sol` of github.com/ethereum/lean-sphincs at
`43aca8f8c6ef488fd64a145f3f58e9a55833702d`, byte for byte: a test checks its SHA-256,
`48fb924fb3f10990d806cce451a58908f32fcb9cd179ba8b084c0aace871bead`, the one upstream records in `evm/gas.json`. It
is compiled with upstream's settings (solc 0.8.33, via-IR, 1,000,000 optimizer runs, Cancun); the account and
the factory with 200 runs, which makes an account 2,385 bytes to deploy and not 3,456. `foundry.toml` says how.

The parameter set is `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340`: 18-byte hashes, a hypertree of heights
18 + 5 + 5, FORS 16 x 10, WOTS+C with 36 chains of 16. At the pinned commit the Lean specification
(`formal/Scheme/Spec.lean`) is still on the previous parameter set; it is on this one from `64944f8`, two commits
later (merged as `898685d`), where the verifier and the reference signer are the same files. It bounds the
signatures of one key: 287,700 for a key of the standard profile, 29,040,000 for the automated one. Every signed
user operation counts, whether it lands or not. The signer has no state to keep.

## Tests

    forge test                 # 25 tests, a few seconds
    forge test --isolate -vv   # the same, each call a transaction: prints the gas below
    python3 script/kat.py --check   # the reference signatures are what the reference signer gives (2 minutes)

Clone with `--recurse-submodules` (forge-std v1.15.0, account-abstraction v0.9.0, openzeppelin-contracts v5.5.0).

Two signers sign in the tests:

- [script/sphincs.py](script/sphincs.py), upstream's reference signer (`evm/sphincs.py` at the same commit,
  unchanged). `script/kat.py` signs three hashes with it under two keys of the standard profile, into
  [test/fixtures/kat.json](test/fixtures/kat.json); a test has the account accept each.
- [test/utils/LeanSphincsSigner.sol](test/utils/LeanSphincsSigner.sol), a signer in Solidity written for these
  tests, so that they sign the hash of a real user operation inside `forge test` and send it through
  `EntryPoint.handleOps`. It follows the specification for everything a verifier sees, and derives its secrets
  with Keccak-256 where the specification uses SHAKE256: its signatures are valid, its keys are not those of the
  specification for the same seed. Test only.

The tests cover: the factory (predicted address, idempotent, one account per key, refused keys); user operations
through the EntryPoint (deployment by `initCode`, `execute`, `executeBatch`, withdrawing the deposit; refused:
another key, a changed operation, a replay, a signature made for another EntryPoint); the account alone (only
the EntryPoint may call it; a changed bit in one byte in 11 of a signature, other lengths, other hashes and
random bytes fail without a revert; the prefund); that the account, the factory and the verifier touch no
storage, and that the code of the account and of the verifier has none of the instructions ERC-7562 forbids in
validation.

## Gas

Measured by `forge test --isolate -vv`, a bundle of one user operation as one transaction (the 21,000 and the
calldata included; Cancun rules, no paymaster):

| | gas | calldata |
|---|---|---|
| `handleOps`, one call from a deployed account | 335,768 | 6,404 bytes, 94,268 gas of it |
| `handleOps`, the account deployed by `initCode` and one payment | 871,932 | 6,468 bytes, 95,268 gas of it |
| `validateUserOp` alone, called warm (`forge test -vv`, no `--isolate`) | about 84,300 | |

Upstream measures the verifier's own call at 84,719 gas at most (`evm/gas.json` at the pinned commit, the
verifier's address cold; 82,219 warm, measured one commit later on the same file).

## Deployment

    forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast --private-key $KEY

It deploys the verifier and the factory through the deterministic CREATE2 deployer, for the EntryPoint v0.9
(`0x433709009B8330FDa32311DF1C2AFA402eD8D009`, or `ENTRY_POINT`). Nothing is deployed yet.

## Licenses

MIT. `src/LeanSphincs.sol` and `script/sphincs.py` are from ethereum/lean-sphincs, MIT or Apache-2.0: see
[licenses/](licenses).
