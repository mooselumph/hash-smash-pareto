#!/usr/bin/env python3
"""Reproduce every in-scope historical source-unit and numerator gate cost.

This organizer-only analysis imports only trusted repository code.  It preserves
the frozen v1 SHA-256/r39 generator and adds arbitrary-state Keccak-f[1600]
permutation circuits for the historical SHA3 target unit.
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

from scripts.reference_gate_costs import (
    Circuit,
    blake3_64_byte_cost,
)
from scripts.reference_historical_target_gate_costs import (
    numerator_gate_count as sha256_numerator_gate_count,
    sha256_arbitrary_compression_circuit,
    source_reference_operation_cost as sha256_source_operation_cost,
)
from scripts.reference_operation_costs import Word
from verifier import blake3, hash_functions, keccak
from verifier.errors import VerificationError
from verifier.io import sha256_bytes
from verifier.keccak import RHO_OFFSETS, ROUND_CONSTANTS


ROOT = Path(__file__).resolve().parents[1]
SOURCE_NORMALIZERS_PATH = (
    ROOT
    / "scoring-policies/hashsmash-score-only-v5-historical-source-normalizers-v2.json"
)
NUMERATOR_COSTS_PATH = (
    ROOT / "cost-models/collision-gates-v2-historical-numerator-workloads-v1.json"
)
CONVERSIONS_PATH = (
    ROOT
    / "scoring-policies/hashsmash-score-only-v5-historical-target-conversions-v2.json"
)
GATE_MODEL_PATH = ROOT / "cost-models/collision-gates-v2.json"
SOURCE_MODEL_PATH = ROOT / "cost-models/collision-frontier-v5.json"
VECTOR_SEED = 20261124
VECTOR_COUNT_PER_TARGET = 4
PRODUCTION_REVISIONS = {
    "599dd143fa7432605cbc43fb8f5044d029775099":
        "74c87346c8c1e11bb0b164ae3b865b0a836de342",
    "4ae50b1f4dcc5e0504430e5ba47077b4657575e8":
        "24628e05887a67beca31511aed52d0919acbc4c5",
}
TRUSTED_IDENTITIES = {
    "cost-models/collision-frontier-v5.json":
        "c61fd9be95f5bc39e850e0506d5346299a72d52e45e02f7eab07ff8f5b26af29",
    "cost-models/collision-gates-v2.json":
        "3bfaf453151189d9d3d5c5d925417cdd9d4ddd9ca5b41283a12cf29260595f2d",
    "scripts/reference_operation_costs.py":
        "bd49175d6dd92878e6d0f7d2c089498cc17c2c1faf27831a67cf968624c43d35",
    "verifier/hash_functions.py":
        "e6dd2fb841295968ed3f6a431c904ddace254ec35ea084251055376906e3f8d2",
    "verifier/keccak.py":
        "95ce77dff0476301c05057e01296f3e3507c4926423257540cfc3e5fd36ee0ae",
    "verifier/blake3.py":
        "bf67aca295b45b06621891d9219c71166e5855b1afd0464a87d1dbb1314f0237",
}


def sha3_source_operation_cost(rounds: int) -> int:
    """Count the historical arbitrary-state Keccak-f[1600] permutation."""
    Word.operations = 0
    keccak._permute_lanes([Word(index) for index in range(25)], 64, rounds)
    return Word.operations


def blake3_source_operation_cost(rounds: int = 3) -> int:
    """Count the historical one-block unkeyed BLAKE3 root operation."""
    Word.operations = 0
    blake3._compress(
        tuple(Word(value) for value in blake3.IV),
        tuple(Word(index) for index in range(16)),
        Word(0), Word(64), Word(11), rounds,
    )
    return Word.operations


def sha3_arbitrary_permutation_circuit(
        rounds: int) -> tuple[Circuit, list[list[int]]]:
    """Build one reduced-round Keccak-f[1600] permutation on a variable state."""
    circuit = Circuit()
    lanes = [circuit.word(64) for _ in range(25)]
    for constant in ROUND_CONSTANTS[:rounds]:
        parity = []
        for x in range(5):
            column = [lanes[x + 5 * y] for y in range(5)]
            parity.append(circuit.wxor(
                circuit.wxor(
                    circuit.wxor(column[0], column[1]),
                    circuit.wxor(column[2], column[3]),
                ),
                column[4],
            ))
        theta = [
            circuit.wxor(
                parity[(x - 1) % 5],
                circuit.rol(parity[(x + 1) % 5], 1),
            )
            for x in range(5)
        ]
        moved: list[list[int] | None] = [None] * 25
        for y in range(5):
            for x in range(5):
                index = x + 5 * y
                moved[y + 5 * ((2 * x + 3 * y) % 5)] = circuit.rol(
                    circuit.wxor(lanes[index], theta[x]),
                    RHO_OFFSETS[index],
                )
        next_lanes = []
        for y in range(5):
            for x in range(5):
                current = moved[x + 5 * y]
                right = moved[(x + 1) % 5 + 5 * y]
                far = moved[(x + 2) % 5 + 5 * y]
                assert current is not None and right is not None and far is not None
                next_lanes.append(circuit.wxor(
                    current,
                    circuit.wand([bit ^ 1 for bit in right], far),
                ))
        lanes = next_lanes
        lanes[0] = circuit.wxor(
            lanes[0], circuit.word(64, constant=constant),
        )
    return circuit, lanes


def sha3_numerator_gate_count(rounds: int) -> int:
    circuit, outputs = sha3_arbitrary_permutation_circuit(rounds)
    return circuit.live_gate_count(outputs)


def target_rows() -> dict[str, dict[str, int | str]]:
    model = json.loads(GATE_MODEL_PATH.read_text())
    denominators = model["reference_gate_costs"]
    rows: dict[str, dict[str, int | str]] = {}
    for rounds in range(39, 65):
        target = f"sha256-r{rounds}"
        rows[target] = {
            "family": "sha256",
            "rounds": rounds,
            "source_reference_operation_cost":
                sha256_source_operation_cost(rounds),
            "numerator_workload_id":
                f"sha256-r{rounds}-arbitrary-state-block-compression-v1",
            "numerator_gate_count": sha256_numerator_gate_count(rounds),
            "normalization_denominator_gate_count": denominators[target],
        }
    for rounds in range(7, 25):
        target = f"sha3-256-r{rounds}"
        rows[target] = {
            "family": "sha3-256",
            "rounds": rounds,
            "source_reference_operation_cost": sha3_source_operation_cost(rounds),
            "numerator_workload_id":
                f"sha3-256-r{rounds}-arbitrary-state-permutation-v1",
            "numerator_gate_count": sha3_numerator_gate_count(rounds),
            "normalization_denominator_gate_count": denominators[target],
        }
    rows["blake3-r3"] = {
        "family": "blake3",
        "rounds": 3,
        "source_reference_operation_cost": blake3_source_operation_cost(),
        "numerator_workload_id": "blake3-64-byte-one-block-complete-hash-v1",
        "numerator_gate_count": blake3_64_byte_cost(3),
        "normalization_denominator_gate_count": denominators["blake3-r3"],
    }
    return rows


def verify_sha256_vectors(rounds: int) -> None:
    circuit, outputs = sha256_arbitrary_compression_circuit(rounds)
    rng = random.Random(VECTOR_SEED + rounds)
    for vector in range(VECTOR_COUNT_PER_TARGET):
        state = tuple(rng.getrandbits(32) for _ in range(8))
        words = [rng.getrandbits(32) for _ in range(16)]
        actual = circuit.evaluate_words(outputs, list(state) + words, 32)
        expected = hash_functions._compress(
            "sha256", state, struct.pack(">16I", *words), rounds,
        )
        if tuple(actual) != expected:
            raise VerificationError(
                f"historical SHA-256/r{rounds} circuit vector {vector} mismatch"
            )


def verify_sha3_vectors(rounds: int) -> None:
    circuit, outputs = sha3_arbitrary_permutation_circuit(rounds)
    rng = random.Random(VECTOR_SEED + 1000 + rounds)
    for vector in range(VECTOR_COUNT_PER_TARGET):
        lanes = [rng.getrandbits(64) for _ in range(25)]
        actual = circuit.evaluate_words(outputs, lanes, 64)
        state = b"".join(lane.to_bytes(8, "little") for lane in lanes)
        expected_bytes = keccak.permutation(state, width_bits=1600, rounds=rounds)
        expected = [
            int.from_bytes(expected_bytes[index:index + 8], "little")
            for index in range(0, 200, 8)
        ]
        if actual != expected:
            raise VerificationError(
                f"historical SHA3-256/r{rounds} circuit vector {vector} mismatch"
            )


def verify_registries(rows: dict[str, dict[str, int | str]]) -> None:
    for relative, expected in TRUSTED_IDENTITIES.items():
        if sha256_bytes((ROOT / relative).read_bytes()) != expected:
            raise VerificationError(f"trusted identity changed: {relative}")
    normalizers = json.loads(SOURCE_NORMALIZERS_PATH.read_text())
    numerators = json.loads(NUMERATOR_COSTS_PATH.read_text())
    conversions = json.loads(CONVERSIONS_PATH.read_text())
    if normalizers.get("entries") != {
        target: {
            "source_reference_operation_cost":
                row["source_reference_operation_cost"],
        }
        for target, row in rows.items()
    }:
        raise VerificationError("historical source-normalizer table changed")
    if numerators.get("gate_counts") != {
        target: row["numerator_gate_count"] for target, row in rows.items()
    }:
        raise VerificationError("historical numerator gate-cost table changed")
    if conversions.get("entries") != {
        target: {
            "source_normalizer_target": target,
            "numerator_workload_id": row["numerator_workload_id"],
            "normalization_denominator_gate_count":
                row["normalization_denominator_gate_count"],
        }
        for target, row in rows.items()
    }:
        raise VerificationError("historical target-conversion table changed")


def verify_all() -> dict[str, dict[str, int | str]]:
    rows = target_rows()
    verify_registries(rows)
    for rounds in range(39, 65):
        verify_sha256_vectors(rounds)
    for rounds in range(7, 25):
        verify_sha3_vectors(rounds)
    if rows["sha256-r39"]["source_reference_operation_cost"] != 2812:
        raise VerificationError("SHA-256/r39 source denominator changed")
    if rows["sha256-r39"]["numerator_gate_count"] != 67133:
        raise VerificationError("SHA-256/r39 numerator changed")
    if rows["sha3-256-r24"]["numerator_gate_count"] != 153600:
        raise VerificationError("SHA3 arbitrary permutation is not 6400 gates/round")
    if rows["blake3-r3"]["source_reference_operation_cost"] != 638:
        raise VerificationError("BLAKE3/r3 source denominator changed")
    if rows["blake3-r3"]["numerator_gate_count"] != 24004:
        raise VerificationError("BLAKE3/r3 numerator changed")
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rows = verify_all() if args.check else target_rows()
    print(json.dumps({
        "production_revisions": PRODUCTION_REVISIONS,
        "targets": rows,
        "verified_vectors_per_target":
            VECTOR_COUNT_PER_TARGET if args.check else 0,
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
