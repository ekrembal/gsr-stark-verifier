"""Replay both child decisions and the terminal decision with morpsa."""

import hashlib
import json
from contextlib import nullcontext
from pathlib import Path

from morpsa import loader
from morpsa.digest import sha256_clear


def verify(entry):
    path = Path("python/fixtures") / entry["directory"]
    name = entry["name"]
    payload = (path / f"{name}.morpsp").read_bytes()
    if (
        len(payload) != entry["proof_bytes"]
        or hashlib.sha256(payload).hexdigest() != entry["proof_sha256"]
    ):
        raise ValueError(f"{name} differs from the reference proof")
    with sha256_clear() if name == "clear" else nullcontext():
        decider, (key,) = loader.decider_for(path)
        if key.hex() != entry["key"]:
            raise ValueError(f"{name} family key mismatch")
        decision = decider.decide(payload, b"decider-level-file", 0, "KeyOnly")
        after = decision.transcript.challenge()
        outputs = b"".join(x.to_bytes(16, "little") for x in decision.outputs)
        if (
            f"{after:032x}" != entry["after"]
            or len(decision.outputs) != 25
            or outputs != (path / f"{name}.outputs").read_bytes()
            or hashlib.sha256(outputs).hexdigest() != entry["outputs_sha256"]
        ):
            raise ValueError(f"{name} disagrees with the native decision")
    print(f"{name} verified, {len(payload)} bytes, 25 matching outputs")


if __name__ == "__main__":
    for item in json.loads(Path(__file__).with_name("proofs.json").read_text()):
        verify(item)
