"""Two standard Tapleaf 0xc2 spends. The first commits to the live state AND the second program."""

import hashlib
import json
import subprocess
import sys
from collections import Counter
from tempfile import NamedTemporaryFile

from tape import ROOT, Compiled, Script, assemble
from verifier import BYTEREV, program

# isort: split
import compress
from gsr import op_success_offsets

sys.path.append(str(ROOT.parent / "recursive-stwo/tools"))
from transaction import NUMS, meter_request

# isort: split
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript, taproot_construct

BUILD = ROOT / "build"
METER = ROOT.parent / "recursive-stwo/build/harness/gsr-meter"
LEAF = 0xC2
AMOUNT = 5_000_000_000
FEE = 200_000
CONTROL = bytes.fromhex("000010000000")
OUTPUTS = bytes.fromhex("000100020003")
# Regtest demonstration only. The final output pays the generator point.
DEST = bytes.fromhex("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")


def tag(name):
    return hashlib.sha256(name.encode()).digest() * 2


def state_leaf():
    # A version c0 OP_RETURN <32 bytes> sibling cannot spend the coin.
    return assemble(["SHA256", tag("TapLeaf") + b"\xc0\x22\x6a\x20", "SWAP", "CAT", "SHA256"])


def authenticate_state():
    return state_leaf().extend(
        assemble(
            [
                CONTROL,
                "TX",
                "SIZE",
                65,
                "NUMEQUALVERIFY",
                32,
                "RIGHT",
                "EQUALVERIFY",
            ]
        )
    )


def lock_successor(leaf_hash):
    # TapBranch sorts its children lexicographically. Compare reversed digests
    # as unsigned little-endian integers, leaving the hashes themselves intact.
    s = state_leaf().data(leaf_hash).op("2DUP")
    s.code += BYTEREV
    s.op("SWAP")
    s.code += BYTEREV
    return s.extend(
        assemble(
            [
                "LESSTHAN",
                "IF",
                "SWAP",
                "ENDIF",
                "CAT",
                tag("TapBranch"),
                "SWAP",
                "CAT",
                "SHA256",
                tag("TapTweak") + NUMS,
                "SWAP",
                "CAT",
                "SHA256",
                NUMS,
                "TWEAKADD",
                (AMOUNT - FEE).to_bytes(8, "little") + b"\x22\x51\x20",
                "SWAP",
                "CAT",
                OUTPUTS,
                "TX",
                "EQUALVERIFY",
                1,
            ]
        )
    )


def optimize(script, *, include_bodies=False):
    """Extract disjoint repeated instruction windows in batches using the shared macro encoder."""
    m = compress.Compressor(script, 1)
    if include_bodies:
        # The MiniVM fold and polynomial macros share arithmetic subroutines.
        m.seqs.update(enumerate(m.old_bodies))
    for n in [8, 5, 3, 2] * 4:
        available = 253 - m.n_old - len(m.new)
        if not available:
            break
        costs = [m.cost(i) for i in range(len(m.toks))]
        counts = Counter(tuple(seq[i : i + n]) for seq in m.seqs.values() for i in range(len(seq) - n + 1))

        def saving(k, costs=costs, counts=counts):
            return (sum(costs[i] for i in k) - 2) * (counts[k] - 1) - 6

        candidates = [k for k, count in counts.items() if count >= 3 and saving(k) >= 50]
        prefixes, suffixes = set(), set()
        for k in sorted(candidates, key=saving, reverse=True):
            if any(k[:i] in suffixes or k[-i:] in prefixes for i in range(1, n)):
                continue
            for i in range(1, n):
                suffixes.add(k[-i:])
                prefixes.add(k[:i])
            name = f"n{len(m.new)}"
            m.replace(k, m.tid(("N", name)))
            m.seqs[name] = list(k)
            m.new.append(name)
            available -= 1
            if available <= 0 or len(m.new) % 16 == 0:
                break
    if include_bodies:
        m.old_bodies = [m.seqs.pop(i) for i in range(m.n_old)]
    encoded = m.assemble()[0]
    assert compress.unroll(encoded) == compress.unroll(script)
    return encoded


class Verifier:
    """Compile both static leaves before reading any proof or witness bytes."""

    def __init__(self, destination=DEST):
        t = program()
        self.length = t.length
        first, second = t.steps
        self.first = Compiled(first, [])
        self.second = Compiled(second, first.outputs)
        self.payment = CTxOut(AMOUNT - 2 * FEE, CScript(destination))
        finish = self.second.prefix(authenticate_state())
        finish.extend(assemble([OUTPUTS, "TX", self.payment.serialize(), "EQUALVERIFY", 1]))
        self.uncompressed_size = len(finish.code)
        self.finish = optimize(bytes(finish.code))
        self.leaf = ("verify", self.finish, LEAF)
        leaf_hash = taproot_construct(NUMS, [self.leaf]).leaves["verify"].leaf_hash
        start = self.first.prefix(Script()).extend(lock_successor(leaf_hash))
        self.start = bytes(start.code)
        self.funding = taproot_construct(NUMS, [("verify", self.start, LEAF)])
        for script in (self.start, self.finish):
            if op_success_offsets(script):
                raise ValueError("OP_SUCCESS in verifier")

    def witness(self, proof):
        if len(proof) != self.length:
            raise ValueError(f"expected {self.length} expanded proof bytes")
        return [proof[v.offset : v.offset + v.size] for v in self.first.step.inputs]

    def continuation(self, state):
        digest = hashlib.sha256(b"".join(state)).digest()
        return taproot_construct(NUMS, [self.leaf, (None, b"\x6a\x20" + digest, 0xC0)])

    def spends(self, proof, txid=0, index=0):
        witness = self.witness(proof)
        state, _ = self.first.evaluate(witness)
        continuation = self.continuation(state)
        tx1 = spend(self.funding, witness, CTxOut(AMOUNT - FEE, continuation.scriptPubKey), txid, index)
        tx2 = spend(continuation, state, self.payment, tx1.txid_int, 0)
        return tx1, tx2


def spend(taproot, witness, output, txid, index):
    leaf = taproot.leaves["verify"]
    control = bytes([LEAF | taproot.negflag]) + NUMS + leaf.merklebranch
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(txid, index))]
    tx.vout = [output]
    tx.wit.vtxinwit = [CTxInWitness()]
    tx.wit.vtxinwit[0].scriptWitness.stack = witness + [leaf.script, control]
    return tx


def bundle(tx):
    stack = tx.wit.vtxinwit[0].scriptWitness.stack
    return {"script": stack[-2].hex(), "witness": [v.hex() for v in stack[:-2]]}


def meter(tx, prevout):
    b = bundle(tx)
    req = meter_request(b, tx, prevout.nValue)
    # transaction.meter_request assumes a one-leaf tree. Supply the actual spent
    # scriptPubKey, which includes the state sibling for the second input.
    req["spent_outputs"][0]["script_pub_key"] = prevout.scriptPubKey.hex()
    BUILD.mkdir(exist_ok=True)
    with NamedTemporaryFile("w", dir=BUILD) as tmp:
        json.dump(req, tmp)
        tmp.flush()
        p = subprocess.run([METER, tmp.name], capture_output=True, text=True, check=False)
    if not p.stdout:
        raise RuntimeError(f"meter exit {p.returncode}: {p.stderr}")
    return json.loads(p.stdout)
