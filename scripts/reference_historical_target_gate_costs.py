#!/usr/bin/env python3
"""Reproduce historical source-unit and Boolean numerator costs.

This organizer-only analysis never imports or executes participant code.  It
uses the collision-gates-v2 AND/XOR circuit implementation without modifying
that generator or either frozen collision-gates model.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import random
import struct
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.reference_gate_costs import Circuit
from scripts.reference_operation_costs import Word
from verifier import hash_functions
from verifier.errors import VerificationError
from verifier.io import sha256_bytes


ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = (
    ROOT
    / "scoring-policies/hashsmash-score-only-v5-historical-target-conversions-v1.json"
)
TARGET_ID = "sha256-r39"
WORKLOAD_ID = "sha256-r39-arbitrary-state-block-compression-v1"
ROUNDS = 39
EXPECTED_SOURCE_OPERATION_COST = 2812
EXPECTED_GATE_COUNT = 67133
VECTOR_SEED = 20261120
VECTOR_COUNT = 64
FROZEN_IDENTITIES = {
    "cost-models/collision-gates-v1.json":
        "dd17f1cb78fd60c7406517877ed987918ce940b37e594417709b00e31353f04d",
    "cost-models/collision-gates-v2.json":
        "3bfaf453151189d9d3d5c5d925417cdd9d4ddd9ca5b41283a12cf29260595f2d",
    "cost-models/collision-frontier-v5.json":
        "c61fd9be95f5bc39e850e0506d5346299a72d52e45e02f7eab07ff8f5b26af29",
    "scripts/reference_gate_costs.py":
        "e5a039d26d28f18eba5f92389e972305bdc2e97cec143552ad112c3933acf5e1",
    "scripts/reference_operation_costs.py":
        "bd49175d6dd92878e6d0f7d2c089498cc17c2c1faf27831a67cf968624c43d35",
    "pareto/target-profiles/sha256-r39-prefix-v1.json":
        "3dba3377925090b79a29ba320b369fce47be4aa5a2b26e94172b8b434695da49",
}


def source_reference_operation_cost(rounds: int = ROUNDS) -> int:
    """Count the historical reference compressor's primitive word operations."""
    Word.operations = 0
    state = tuple(Word(value) for value in hash_functions.IV["sha256"])
    words = tuple(Word(index) for index in range(16))
    with patch.object(hash_functions.struct, "unpack", return_value=words):
        hash_functions._compress("sha256", state, bytes(64), rounds)
    return Word.operations


def sha256_arbitrary_compression_circuit(
        rounds: int = ROUNDS) -> tuple[Circuit, list[list[int]]]:
    """Build one SHA-256 compression with variable state and message block."""
    circuit = Circuit()
    incoming = [circuit.word(32) for _ in range(8)]
    words = [circuit.word(32) for _ in range(16)]

    def sigma(
            word: list[int], first: int, second: int, third: int,
            *, shift: bool = False) -> list[int]:
        tail = circuit.shr(word, third) if shift else circuit.ror(word, third)
        return circuit.wxor(
            circuit.wxor(circuit.ror(word, first), circuit.ror(word, second)),
            tail,
        )

    for index in range(16, rounds):
        words.append(circuit.plus(
            words[index - 16],
            sigma(words[index - 15], 7, 18, 3, shift=True),
            words[index - 7],
            sigma(words[index - 2], 17, 19, 10, shift=True),
        ))

    a, b, c, d, e, f, g, h = incoming
    for index in range(rounds):
        choose = circuit.wxor(
            circuit.wand(e, f),
            circuit.wand([bit ^ 1 for bit in e], g),
        )
        t1 = circuit.plus(
            h,
            sigma(e, 6, 11, 25),
            choose,
            circuit.word(32, constant=hash_functions.SHA256_K[index]),
            words[index],
        )
        majority = circuit.wxor(
            circuit.wand(a, b),
            circuit.wand(circuit.wxor(a, b), c),
        )
        t2 = circuit.plus(sigma(a, 2, 13, 22), majority)
        a, b, c, d, e, f, g, h = (
            circuit.plus(t1, t2), a, b, c,
            circuit.plus(d, t1), e, f, g,
        )

    outputs = [
        circuit.plus(old, new)
        for old, new in zip(incoming, (a, b, c, d, e, f, g, h))
    ]
    return circuit, outputs


def numerator_gate_count(rounds: int = ROUNDS) -> int:
    circuit, outputs = sha256_arbitrary_compression_circuit(rounds)
    return circuit.live_gate_count(outputs)


def verify_vectors() -> None:
    """Compare the circuit with the independent organizer compressor."""
    circuit, outputs = sha256_arbitrary_compression_circuit()
    rng = random.Random(VECTOR_SEED)
    for vector in range(VECTOR_COUNT):
        state = tuple(rng.getrandbits(32) for _ in range(8))
        words = [rng.getrandbits(32) for _ in range(16)]
        actual = circuit.evaluate_words(outputs, list(state) + words, 32)
        expected = hash_functions._compress(
            "sha256", state, struct.pack(">16I", *words), ROUNDS,
        )
        if tuple(actual) != expected:
            raise VerificationError(
                f"historical SHA-256/r39 circuit vector {vector} mismatch"
            )


def verify_policy() -> None:
    for relative, expected in FROZEN_IDENTITIES.items():
        actual = sha256_bytes((ROOT / relative).read_bytes())
        if actual != expected:
            raise VerificationError(f"frozen identity changed: {relative}")
    if source_reference_operation_cost() != EXPECTED_SOURCE_OPERATION_COST:
        raise VerificationError("historical source operation cost changed")
    if numerator_gate_count() != EXPECTED_GATE_COUNT:
        raise VerificationError("historical SHA-256/r39 numerator changed")
    verify_vectors()

    policy = json.loads(POLICY_PATH.read_text())
    if (
        not isinstance(policy, dict)
        or policy.get("id")
            != "hashsmash-score-only-v5-historical-target-conversions-v1"
        or set(policy.get("entries", {})) != {TARGET_ID}
    ):
        raise VerificationError("historical target conversion policy is invalid")
    entry = policy["entries"][TARGET_ID]
    workload = entry.get("numerator_workload", {})
    if (
        entry.get("source_reference_operation_cost")
            != EXPECTED_SOURCE_OPERATION_COST
        or entry.get("source_operation_weights")
            != {
                "target_compression": 1,
                "word_operation": 1 / EXPECTED_SOURCE_OPERATION_COST,
            }
        or workload.get("id") != WORKLOAD_ID
        or workload.get("gate_count") != EXPECTED_GATE_COUNT
        or workload.get("input_bits") != 768
    ):
        raise VerificationError("historical target conversion values changed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        verify_policy()
    print(json.dumps({
        "target_id": TARGET_ID,
        "rounds": ROUNDS,
        "source_reference_operation_cost": source_reference_operation_cost(),
        "numerator_workload_id": WORKLOAD_ID,
        "numerator_gate_count": numerator_gate_count(),
        "input_bits": 768,
        "verified_vectors": VECTOR_COUNT if args.check else 0,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
