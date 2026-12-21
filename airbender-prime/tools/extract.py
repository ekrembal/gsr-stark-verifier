"""Derive the circuit-only algebra from Airbender's generated Solidity.

Use solc's Yul AST, evaluating static table reads and loop counters. Only the
gate equations and cache slots are imported. No proof data is an input.
"""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

P = 7 * 2**120 + 1
ROOT = Path(__file__).resolve().parents[1]
OFFSETS = {
    "POINT_PTR": 10000,
    "MEMORY_CHALLS_PTR": 20000,
    "LOGUP_CHALLS_PTR": 30000,
    "GKR_CIRCUIT_CACHE_PTR": 40000,
    "GKR_GATEVAL_PTR": 50000,
    "GKR_QTABLE_PTR": 60000,
}
CONSTANTS = {
    "P": P,
    "P_PTR": 0,
    "CIRCUIT_PTR": 32,
    "SETUP_ADDRESS_PTR": 64,
    "MASK": 2**128 - 1,
    "__TEMPLATE_GKR_CIRCUIT_LAYER_ROUNDS": 21,
    "__TEMPLATE_INITS_TEARDOWNS_TOP_BITS_0": 0,
    "__TEMPLATE_INITS_TEARDOWNS_TOP_BITS_1": 1,
    "__TEMPLATE_SETUP_QTABLE_CODE_OFFSET": 13057,
    "__TEMPLATE_SETUP_QTABLE_PACKED_BYTES": 3353,
}

PARSE = """
const solc = require('solc')
const content = require('fs').readFileSync(0, 'utf8')
const result = JSON.parse(solc.compile(JSON.stringify({language:'Solidity',
    sources:{'G.sol':{content},'IVerificationRegistry.sol':{content:'pragma solidity >=0.8.0;'}},
    settings:{stopAfter:'parsing',outputSelection:{'*':{'':['ast']}}}})))
if (!result.sources['G.sol']) throw Error(JSON.stringify(result.errors))
function visit(node) {
    if (!node || typeof node !== 'object') return
    if (node.nodeType === 'InlineAssembly') {
        process.stdout.write(JSON.stringify(node.AST))
        return
    }
    for (const x of Object.values(node)) visit(x)
}
visit(result.sources['G.sol'].ast)
"""


class Layer:
    def __init__(self, funcs, setup):
        self.funcs = funcs
        self.setup = setup
        self.memory = {0: P, 32: 70000, 64: 0}
        self.ops = []
        for base, prefix, count in [(10000, "z", 21), (20000, "m", 7), (30000, "l", 2)]:
            self.memory.update({base + 32 * i: f"{prefix}{i}" for i in range(count)})

    def expression(self, e, env):
        ty = e["nodeType"]
        if ty == "YulIdentifier":
            return env[e["name"]]
        if ty == "YulLiteral":
            return int(e["value"], 0)
        assert ty == "YulFunctionCall"
        f = e["functionName"]["name"]
        args = [self.expression(v, env) for v in e["arguments"]]
        if f in OFFSETS:
            return OFFSETS[f]
        if f in self.funcs:
            fn = self.funcs[f]
            loc = CONSTANTS.copy()
            for name, x in zip(fn.get("parameters", []), args, strict=True):
                loc[name["name"]] = x
            ret = [v["name"] for v in fn.get("returnVariables", [])]
            for r in ret:
                loc[r] = 0
            self.block(fn["body"], loc)
            return loc[ret[0]] if ret else None
        if f == "extcodecopy":
            assert args == [0, 60000, 13057, 3353]
            return
        a = args[0]
        if f == "mload":
            if 60000 <= a < 63353:
                i = 13057 + a - 60000
                return int.from_bytes(self.setup[i : i + 32].ljust(32, b"\0"), "big")
            if 70000 <= a < 70000 + 16 * 106 and a % 16 == 0:
                return ("lane", (a - 70000) // 16)
            if 50000 <= a < 50000 + 120 * 32:
                return self.memory.get(a, 0)
            return self.memory[a]
        b = args[1]
        if f == "mstore":
            self.memory[a] = b
            return
        if f == "shr" and isinstance(b, tuple):
            assert a == 128
            return f"v{b[1]}"
        if f in ("mulmod", "addmod"):
            assert args[2] == P
            f = f[:-3]
        if f == "mod":
            assert b == P
            return a
        if isinstance(a, int) and isinstance(b, int):
            if f == "add":
                return a + b
            if f == "sub":
                return a - b
            if f == "mul":
                return a * b
            if f == "lt":
                return a < b
            if f == "gt":
                return a > b
            if f == "shl":
                return b << a
            if f == "shr":
                return b >> a
            if f == "byte":
                return b >> (248 - 8 * a) & 255
            if f == "and":
                return a & b
        assert f in ("add", "mul", "sub"), (f, args)
        self.ops.append([f, a, b])
        return "t" + str(len(self.ops) - 1)

    def block(self, block, env):
        for s in block["statements"]:
            ty = s["nodeType"]
            if ty == "YulBlock":
                self.block(s, env)
            elif ty == "YulForLoop":
                self.block(s["pre"], env)
                while self.expression(s["condition"], env):
                    self.block(s["body"], env)
                    self.block(s["post"], env)
            elif ty == "YulExpressionStatement":
                self.expression(s["expression"], env)
            elif ty in ("YulVariableDeclaration", "YulAssignment"):
                (var,) = s.get("variables", s.get("variableNames"))
                env[var["name"]] = (
                    self.expression(s["value"], env) if "value" in s else 0
                )
            else:
                raise ValueError(ty)

    def gates(self, i):
        # Stop before the equality check. The GSR backend implements that check
        # and all sumcheck and transcript operations directly.
        body = self.funcs["sumcheck_circuit_layer" + str(i)]["body"]["statements"]

        def index(name):
            return next(
                j
                for j, s in enumerate(body)
                if s.get("variables", [{}])[0].get("name") == name
            )

        loc = dict(CONSTANTS, ptr=70000, alpha="alpha")
        self.block({"statements": body[index("acc") : index("rhs") + 1]}, loc)
        return {
            "ops": self.ops,
            "rhs": loc["rhs"],
            "cache": [self.memory[40000 + 32 * k] for k in range([20, 5, 0, 0, 0][i])],
        }


def extract(out, module):
    sol = (out / "GkrWhirVerifier.sol").read_bytes()
    ast = json.loads(
        subprocess.check_output(["node", "-e", PARSE], cwd=module, input=sol)
    )
    funcs = {
        x["name"]: x
        for x in ast["statements"]
        if x["nodeType"] == "YulFunctionDefinition"
    }
    setup = json.loads((out / "setup.json").read_text())
    runtime = bytes.fromhex(setup["contract"]["initcode"][2:])[
        -setup["contract"]["runtime_bytes"] :
    ]
    assert len(runtime) == 16410 and setup["final_pc"] == 264264
    frontier = runtime[1:12801]
    cap = runtime[12801:13057]
    nodes = [frontier[i : i + 25] + bytes(7) for i in range(0, len(frontier), 25)]
    while len(nodes) > 8:
        nodes = [
            hashlib.sha256(a + b).digest()[:25] + bytes(7)
            for a, b in zip(nodes[::2], nodes[1::2])
        ]
    assert b"".join(w[i : i + 4][::-1] for w in nodes for i in range(0, 32, 4)) == cap
    layers = [Layer(funcs, runtime).gates(i) for i in range(5)]
    print("algebraic operations", [len(l["ops"]) for l in layers])
    return {
        "solidity_sha256": hashlib.sha256(sol).hexdigest(),
        "final_pc": setup["final_pc"],
        "setup_cap": cap.hex(),
        "frontier": frontier.hex(),
        "layers": layers,
    }


def compare(out, profile):
    fixtures = ROOT / "fixtures"
    if profile != json.loads((fixtures / "circuit.json").read_text()):
        raise ValueError("Circuit or setup differs")
    for name in ("proof.bin", "statement.bin", "layout.json"):
        if (out / name).read_bytes() != (fixtures / name).read_bytes():
            raise ValueError(name + " differs")
    native = json.loads((out / "trace.json").read_text())
    gsr = json.loads((ROOT / "build/cost-report.json").read_text())
    hashes = native["hashLengths"]
    expected = {
        "proof_sha256": native["proofSHA256"],
        "statement_hex": native["statement"].removeprefix("0x"),
        "sha256_calls": sum(hashes.values()),
        "sha256_input_bytes": sum(int(k) * v for k, v in hashes.items()),
        "sha256_multiset": native["hashMultisetSHA256"],
    }
    for k, v in expected.items():
        if gsr[k] != v:
            raise ValueError(k + " differs")
    print("Reference circuit, proof, statement and all SHA-256 digests agree")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("out", type=Path, help="Airbender output directory")
    cli.add_argument("module", type=Path, help="tools/sha256-l1 with solc installed")
    cli.add_argument(
        "--check",
        action="store_true",
        help="Compare reference artifacts with the last demo run",
    )
    args = cli.parse_args()
    profile = extract(args.out, args.module)
    if args.check:
        compare(args.out, profile)
    else:
        (ROOT / "fixtures/circuit.json").write_text(
            json.dumps(profile, separators=(",", ":")) + "\n"
        )
