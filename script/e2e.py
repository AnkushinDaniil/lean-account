#!/usr/bin/env python3
"""The life of a default account on a live chain, by real user operations.

    1. initCode calls Factory4337 to create the proxy and validation installs LeanAccountWith4337
    2. a payment from the account, now that it exists; both signatures
    3. both current signers authorize rotation to leanSphincs alone during validation
    4. a payment with the leanSphincs signature alone

Each user operation is sent to a bundler when BUNDLER_URL is set, and otherwise (or when the bundler refuses it) by
a transaction that calls EntryPoint.handleOps itself, from a throwaway key made for that: the EntryPoint takes
handleOps only from an address without code, which a funding key with an EIP-7702 delegation is not. The leanSphincs signatures are made by
lib/lean-sphincs/evm/sphincs.py, upstream's reference signer (pure Python: a minute for the key, some seconds per signature).

    RPC_URL        the chain
    PRIVATE_KEY    a funded key: it gives the account, and the key that sends handleOps when no bundler does, their ether
    FACTORY_4337   the Factory4337 address
    IMPLEMENTATION the LeanAccountWith4337 migration target
    BUNDLER_URL    optional: an ERC-4337 bundler that serves the EntryPoint of the bootloader
    E2E_STATE      optional: the file of the account's keys (another file is another account)
    RECIPIENT      optional: who the payments go to (default: the address of PRIVATE_KEY)

The keys of the account are made on the first run and kept in script/.e2e.json (not committed): throwaway keys of a
test account. Needs Foundry's `cast`.
"""

import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib", "lean-sphincs", "evm"))
import sphincs

STATE = os.environ.get("E2E_STATE") or os.path.join(HERE, ".e2e.json")
RPC = os.environ.get("RPC_URL") or sys.exit("RPC_URL is not set")
FUNDER_KEY = os.environ.get("PRIVATE_KEY") or sys.exit("PRIVATE_KEY is not set")
FACTORY_4337 = os.environ.get("FACTORY_4337") or sys.exit("FACTORY_4337 is not set")
IMPLEMENTATION = os.environ.get("IMPLEMENTATION") or sys.exit("IMPLEMENTATION is not set")
BUNDLER = os.environ.get("BUNDLER_URL")
OP = "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)"
USER_OPERATION_EVENT = "0x49628fd1471006c1482da88028e9ce4dbb080b815c9b0344d39e5a8e6ec1419f"
GWEI = 10**9


def cast(*args):
    out = subprocess.run(["cast", *args], capture_output=True, text=True)
    if out.returncode:
        raise RuntimeError(out.stderr.strip() or out.stdout.strip())
    return out.stdout.strip()


def call(to, signature, *args):
    return cast("call", to, signature, *args, "--rpc-url", RPC)


def rpc(url, method, params):
    body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    request = urllib.request.Request(url, body, {"Content-Type": "application/json", "User-Agent": "e2e"})
    return json.load(urllib.request.urlopen(request, timeout=60))


def word(high, low):
    """Two 128-bit numbers in a bytes32."""
    return "0x%032x%032x" % (high, low)


class Account:
    def __init__(self):
        self.bootloader = call(FACTORY_4337, "bootloader()(address)")
        self.entry_point = call(self.bootloader, "entryPoint()(address)")
        if (self.bootloader.lower() == IMPLEMENTATION.lower()
                or call(IMPLEMENTATION, "entryPoint()(address)") != self.entry_point):
            sys.exit("expected a separate migration target using the same EntryPoint as the bootloader")
        self.lean_sphincs_verifier = call(FACTORY_4337, "leanSphincsVerifier()(address)")
        if os.path.exists(STATE):
            state = json.load(open(STATE))
        else:
            state = dict(ownerKey="0x" + os.urandom(32).hex(), seed="0x" + os.urandom(32).hex())
        if "relayKey" not in state:
            state["relayKey"] = "0x" + os.urandom(32).hex()
            with open(STATE, "w") as f:
                json.dump(state, f)
            os.chmod(STATE, 0o600)
        self.owner_key = state["ownerKey"]
        self.relay_key = state["relayKey"]
        self.relay = cast("wallet", "address", "--private-key", self.relay_key)
        self.owner = cast("wallet", "address", "--private-key", self.owner_key)
        print("the leanSphincs key (standard profile): about a minute...", flush=True)
        self.pk, self.sk = sphincs.keygen(bytes.fromhex(state["seed"][2:]), sphincs.STANDARD)
        self.keys = (self.owner, "0x" + self.pk[:18].hex(), "0x" + self.pk[18:].hex())
        self.address = call(FACTORY_4337, "getAddress(address,bytes18,bytes18)(address)", *self.keys)

    def implementation(self):
        if cast("code", self.address, "--rpc-url", RPC) == "0x":
            return None
        return call(self.address, "implementation()(address)").lower()

    def signer_count(self):
        return len(json.loads(call(self.address, "signers()((address,bytes)[])", "--json"))[0])

    def operation(self, call_data, verification_gas, call_gas, max_fee, priority_fee, both, update=b""):
        """A signed user operation at the account's next nonce, as the tuple `cast` takes and as a bundler takes it."""
        factory_data = "0x"
        current = self.implementation()
        if current is None:
            factory_data = cast("calldata", "createAccount(address,bytes18,bytes18)", *self.keys)
        nonce = int(call(self.entry_point, "getNonce(address,uint192)(uint256)", self.address, "0").split()[0])
        fields = dict(sender=self.address, nonce=hex(nonce), callData=call_data, callGasLimit=hex(call_gas),
                      verificationGasLimit=hex(verification_gas), preVerificationGas=hex(PRE_VERIFICATION_GAS),
                      maxFeePerGas=hex(max_fee), maxPriorityFeePerGas=hex(priority_fee))
        if factory_data != "0x":
            fields.update(factory=FACTORY_4337, factoryData=factory_data)
        init_code = "0x" if factory_data == "0x" else FACTORY_4337 + factory_data[2:]

        def packed(signature):
            return "(%s,%d,%s,%s,%s,%d,%s,0x,%s)" % (self.address, nonce, init_code, call_data,
                                                     word(verification_gas, call_gas), PRE_VERIFICATION_GAS,
                                                     word(priority_fee, max_fee), signature)

        user_op_hash = call(self.entry_point, "getUserOpHash(%s)(bytes32)" % OP, packed("0x"))
        digest, prefix = user_op_hash, b""
        if update:
            # Both updates start with the hybrid policy. The first can be signed before deployment.
            signers = call(FACTORY_4337, "hybridSigners(address,bytes18,bytes18)((address,bytes)[])", *self.keys)
            epoch = "0" if current is None else call(self.address, "updateNonce()(uint256)").split()[0]
            digest = call(current or self.bootloader,
                          "validationUpdateHash(address,uint256,(address,bytes)[],bytes32,bytes)(bytes32)",
                          self.address, epoch, signers, user_op_hash, "0x" + update.hex())
            prefix = b"BL01" + len(update).to_bytes(4, "big") + update
        signatures = []
        if both:
            # r || s || v, of the hash itself
            signatures.append(bytes.fromhex(cast("wallet", "sign", "--no-hash", digest,
                                                 "--private-key", self.owner_key)[2:]))
        # leanSphincs signs the 36 bytes hash || 0x00000000
        message = bytes.fromhex(digest[2:]) + bytes(4)
        signature = sphincs.sign(self.sk, message)
        assert sphincs.verify(self.pk, message, signature)
        signatures.append(signature)
        # each signature after its length on 2 bytes
        blob = "0x" + (prefix + b"".join(len(s).to_bytes(2, "big") + s for s in signatures)).hex()
        fields["signature"] = blob
        return user_op_hash, packed(blob), fields


PRE_VERIFICATION_GAS = 450_000
# Empty callData skips execution. Leave the call budget below EntryPoint's unused gas penalty threshold.
UPDATE_CALL_GAS = 30_000


def send(account, what, call_data, verification_gas, call_gas, both, update=b""):
    base_fee = int(cast("basefee", "--rpc-url", RPC))
    priority_fee = GWEI // 10
    max_fee = 2 * base_fee + priority_fee
    print("\n%s\n  signing (%s)..." % (what, "ECDSA and leanSphincs" if both else "leanSphincs alone"), flush=True)
    user_op_hash, packed, fields = account.operation(call_data, verification_gas, call_gas, max_fee, priority_fee,
                                                     both, update)
    print("  userOpHash %s, signature %d bytes" % (user_op_hash, len(fields["signature"]) // 2 - 1))
    relay = account.relay
    # a call of handleOps first: it reverts with the EntryPoint's reason if the operation is not valid
    call(account.entry_point, "handleOps(%s[],address)" % OP, "[%s]" % packed, relay, "--from", relay)

    tx = None
    if BUNDLER:
        answer = rpc(BUNDLER, "eth_sendUserOperation", [fields, account.entry_point])
        if "error" in answer:
            print("  the bundler refuses it: %s" % json.dumps(answer["error"])[:400])
        else:
            print("  accepted by the bundler; waiting for it to be included...", flush=True)
            for _ in range(60):
                time.sleep(5)
                receipt = rpc(BUNDLER, "eth_getUserOperationReceipt", [user_op_hash]).get("result")
                if receipt:
                    tx = receipt["receipt"]["transactionHash"]
                    print("  included by the bundler")
                    break
            else:
                sys.exit("  the bundler did not include it in five minutes")
    if tx is None:
        if int(cast("balance", relay, "--rpc-url", RPC)) < 10**15:
            cast("send", relay, "--value", "2000000000000000", "--private-key", FUNDER_KEY, "--rpc-url", RPC)
        gas = int(cast("estimate", account.entry_point, "handleOps(%s[],address)" % OP, "[%s]" % packed, relay,
                       "--from", relay, "--rpc-url", RPC))
        out = cast("send", account.entry_point, "handleOps(%s[],address)" % OP, "[%s]" % packed, relay,
                   "--private-key", account.relay_key, "--rpc-url", RPC, "--gas-limit", str(gas * 13 // 10), "--json")
        tx = json.loads(out)["transactionHash"]
        print("  sent by handleOps from %s" % relay)

    receipt = json.loads(cast("receipt", tx, "--rpc-url", RPC, "--json"))
    events = [log for log in receipt["logs"] if log["topics"][0] == USER_OPERATION_EVENT and log["topics"][1] == user_op_hash]
    assert int(receipt["status"], 16) == 1 and len(events) == 1, "the transaction has no event of this user operation"
    data = bytes.fromhex(events[0]["data"][2:])
    success, gas_used = int.from_bytes(data[32:64], "big"), int.from_bytes(data[96:128], "big")
    print("  transaction %s (block %d, %d gas)" % (tx, int(receipt["blockNumber"], 16), int(receipt["gasUsed"], 16)))
    cost = int.from_bytes(data[64:96], "big")
    print("  UserOperationEvent: success %s, %d gas charged to the account (%d wei)" % (bool(success), gas_used, cost))
    assert success, "the call of the user operation reverted"
    return tx


def main():
    account = Account()
    funder = cast("wallet", "address", "--private-key", FUNDER_KEY)
    print("account %s (ECDSA key %s, leanSphincs key 0x%s)" % (account.address, account.owner, account.pk.hex()))
    print("EntryPoint %s, bundler: %s" % (account.entry_point, "yes" if BUNDLER else "no"))

    current = account.implementation()
    if current not in (None, account.bootloader.lower(), IMPLEMENTATION.lower()):
        sys.exit("unexpected implementation %s" % current)

    balance = int(cast("balance", account.address, "--rpc-url", RPC))
    if balance < 2 * 10**15:
        cast("send", account.address, "--value", "3000000000000000", "--private-key", FUNDER_KEY, "--rpc-url", RPC)
        print("funded with 0.003 ether")

    # This works for both an undeployed address and a proxy still running the bootloader.
    if current != IMPLEMENTATION.lower():
        send(account, "1. install LeanAccountWith4337 at the proxy address", "0x", 499_999, UPDATE_CALL_GAS, True,
             update=bytes.fromhex(IMPLEMENTATION[2:]))
        assert account.implementation() == IMPLEMENTATION.lower()
        assert account.signer_count() == 2

    recipient = os.environ.get("RECIPIENT") or funder
    pay = cast("calldata", "execute(address,uint256,bytes)", recipient, "100000000000000", "0x")
    if account.signer_count() == 2:
        send(account, "2. a payment of 0.0001 ether, with both signatures", pay, 400_000, 150_000, True)
        signers = "[(%s,0x%s)]" % (account.lean_sphincs_verifier, account.pk.hex())
        digest = call(account.address, "setSignersHash((address,bytes)[])(bytes32)", signers)
        proof = sphincs.sign(account.sk, bytes.fromhex(digest[2:]) + bytes(4))
        # Put the proposed signer's proof in a separate transaction to keep the UserOperation below 8 KiB.
        cast("send", account.address, "proveSigners4337((address,bytes)[],bytes[])", signers,
             "[0x%s]" % proof.hex(), "--private-key", FUNDER_KEY, "--rpc-url", RPC)
        # A zero migration target keeps the current implementation. Empty proofs use the staged proof.
        rotate = cast("abi-encode", "rotate((address,bytes)[],bytes[])", signers, "[]")
        send(account, "3. the account removes its ECDSA signer", "0x", 499_999, UPDATE_CALL_GAS, True,
             update=bytes(20) + bytes.fromhex(rotate[2:]))
        assert account.signer_count() == 1
    send(account, "4. a payment of 0.0001 ether with the leanSphincs signature alone", pay, 400_000, 150_000, False)
    print("\nthe signers of the account now: %s" % call(account.address, "signers()((address,bytes)[])"))


if __name__ == "__main__":
    main()
