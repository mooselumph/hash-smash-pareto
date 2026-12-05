#!/usr/bin/env python3
"""Generate trusted complete-hash Boolean-gate reference costs.

This is organizer-only deterministic analysis. It never imports or executes
participant code. The circuit basis charges one gate for each two-input AND or
XOR; complemented wires, constants, wiring, fanout and fixed permutations are
free. Exact constant identities are propagated and gates outside the selected
256-bit digest cone are removed.
"""

from __future__ import annotations

from collections import Counter
from copy import deepcopy
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verifier.blake3 import IV as BLAKE3_IV, PERMUTATION
from verifier.hash_functions import IV, SHA256_K
from verifier.keccak import RHO_OFFSETS, ROUND_CONSTANTS

ROOT = Path(__file__).resolve().parents[1]
MODEL_V1_PATH = ROOT / "cost-models/collision-gates-v1.json"
MODEL_V2_PATH = ROOT / "cost-models/collision-gates-v2.json"
NUMERATOR_WORKLOAD_ID = "blake3-64-byte-one-block-complete-hash-v1"
LEGACY_CONVERSION_ID = "collision-frontier-v5-k6375-v1"


class Circuit:
    """Boolean circuit with complemented edges and exact local reductions."""

    def __init__(self) -> None:
        self.nodes: list[tuple] = [("constant",)]
        self.input_count = 0

    def gate(self, operation: str, left: int, right: int) -> int:
        if operation == "xor":
            if left == 0:
                return right
            if right == 0:
                return left
            if left == 1:
                return right ^ 1
            if right == 1:
                return left ^ 1
            if left == right:
                return 0
            if left == (right ^ 1):
                return 1
        elif operation == "and":
            if left == 0 or right == 0:
                return 0
            if left == 1:
                return right
            if right == 1:
                return left
            if left == right:
                return left
            if left == (right ^ 1):
                return 0
        else:
            raise ValueError(f"unsupported gate: {operation}")
        literal = len(self.nodes) * 2
        self.nodes.append((operation, left, right))
        return literal

    def xor(self, left: int, right: int) -> int:
        return self.gate("xor", left, right)

    def band(self, left: int, right: int) -> int:
        return self.gate("and", left, right)

    def word(self, bits: int, *, constant: int | None = None) -> list[int]:
        if constant is not None:
            return [(constant >> index) & 1 for index in range(bits)]
        result = []
        for _ in range(bits):
            result.append(len(self.nodes) * 2)
            self.nodes.append(("input", self.input_count))
            self.input_count += 1
        return result

    def wxor(self, left: list[int], right: list[int]) -> list[int]:
        return [self.xor(a, b) for a, b in zip(left, right)]

    def wand(self, left: list[int], right: list[int]) -> list[int]:
        return [self.band(a, b) for a, b in zip(left, right)]

    @staticmethod
    def ror(word: list[int], amount: int) -> list[int]:
        amount %= len(word)
        return word[amount:] + word[:amount]

    @staticmethod
    def rol(word: list[int], amount: int) -> list[int]:
        return Circuit.ror(word, len(word) - amount)

    @staticmethod
    def shr(word: list[int], amount: int) -> list[int]:
        return word[amount:] + [0] * amount

    def add(self, left: list[int], right: list[int]) -> list[int]:
        result = []
        carry = 0
        for index, (a, b) in enumerate(zip(left, right)):
            propagate = self.xor(a, b)
            result.append(self.xor(propagate, carry))
            if index + 1 < len(left):
                carry = self.xor(self.band(a, b), self.band(propagate, carry))
        return result

    def plus(self, *words: list[int]) -> list[int]:
        result = words[0]
        for word in words[1:]:
            result = self.add(result, word)
        return result

    def live_gate_count(self, outputs: list[list[int]]) -> int:
        pending = [literal // 2 for word in outputs for literal in word]
        seen: set[int] = set()
        counts = Counter()
        while pending:
            index = pending.pop()
            if index in seen:
                continue
            seen.add(index)
            node = self.nodes[index]
            if node[0] in ("and", "xor"):
                counts[node[0]] += 1
                pending.extend((node[1] // 2, node[2] // 2))
        return sum(counts.values())

    def evaluate_words(self, outputs: list[list[int]], inputs: list[int], word_bits: int) -> list[int]:
        input_bits = [(word >> bit) & 1 for word in inputs for bit in range(word_bits)]
        if len(input_bits) != self.input_count:
            raise ValueError("input word count does not match circuit")
        values = [0]

        def value(literal: int) -> int:
            return values[literal // 2] ^ (literal & 1)

        for node in self.nodes[1:]:
            if node[0] == "input":
                values.append(input_bits[node[1]])
            elif node[0] == "xor":
                values.append(value(node[1]) ^ value(node[2]))
            else:
                values.append(value(node[1]) & value(node[2]))
        return [sum(value(literal) << bit for bit, literal in enumerate(word))
                for word in outputs]


def _sha256_circuit(rounds: int) -> tuple[Circuit, list[list[int]]]:
    circuit = Circuit()
    initial = [circuit.word(32, constant=value) for value in IV["sha256"]]
    words = [circuit.word(32) for _ in range(8)]
    words += [
        circuit.word(32, constant=0x80000000),
        *[circuit.word(32, constant=0) for _ in range(6)],
        circuit.word(32, constant=256),
    ]

    def sigma(word: list[int], a: int, b: int, c: int, *, shift: bool = False) -> list[int]:
        third = circuit.shr(word, c) if shift else circuit.ror(word, c)
        return circuit.wxor(circuit.wxor(circuit.ror(word, a), circuit.ror(word, b)), third)

    for index in range(16, rounds):
        words.append(circuit.plus(
            words[index - 16],
            sigma(words[index - 15], 7, 18, 3, shift=True),
            words[index - 7],
            sigma(words[index - 2], 17, 19, 10, shift=True),
        ))
    a, b, c, d, e, f, g, h = initial
    for index in range(rounds):
        choose = circuit.wxor(circuit.wand(e, f), circuit.wand([bit ^ 1 for bit in e], g))
        t1 = circuit.plus(
            h, sigma(e, 6, 11, 25), choose,
            circuit.word(32, constant=SHA256_K[index]), words[index],
        )
        majority = circuit.wxor(circuit.wand(a, b), circuit.wand(circuit.wxor(a, b), c))
        t2 = circuit.plus(sigma(a, 2, 13, 22), majority)
        a, b, c, d, e, f, g, h = (
            circuit.plus(t1, t2), a, b, c, circuit.plus(d, t1), e, f, g,
        )
    outputs = [circuit.plus(old, new)
               for old, new in zip(initial, (a, b, c, d, e, f, g, h))]
    return circuit, outputs


def sha256_cost(rounds: int) -> int:
    """32-byte SHA-256 from the standard IV through all 256 digest bits."""
    circuit, outputs = _sha256_circuit(rounds)
    return circuit.live_gate_count(outputs)


def _sha3_256_circuit(rounds: int) -> tuple[Circuit, list[list[int]]]:
    circuit = Circuit()
    lanes = [circuit.word(64, constant=0) for _ in range(25)]
    absorbed = [circuit.word(64) for _ in range(4)]
    # Remaining rate lanes are fixed. Byte 32 is 0x06 and byte 135 is 0x80.
    absorbed += [circuit.word(64, constant=0x06)]
    absorbed += [circuit.word(64, constant=0) for _ in range(11)]
    absorbed += [circuit.word(64, constant=0x8000000000000000)]
    for index, word in enumerate(absorbed):
        lanes[index] = circuit.wxor(lanes[index], word)

    for constant in ROUND_CONSTANTS[:rounds]:
        parity = []
        for x in range(5):
            column = [lanes[x + 5 * y] for y in range(5)]
            parity.append(circuit.wxor(circuit.wxor(circuit.wxor(column[0], column[1]),
                                                   circuit.wxor(column[2], column[3])), column[4]))
        theta = [circuit.wxor(parity[(x - 1) % 5], circuit.rol(parity[(x + 1) % 5], 1))
                 for x in range(5)]
        moved: list[list[int] | None] = [None] * 25
        for y in range(5):
            for x in range(5):
                index = x + 5 * y
                moved[y + 5 * ((2 * x + 3 * y) % 5)] = circuit.rol(
                    circuit.wxor(lanes[index], theta[x]), RHO_OFFSETS[index])
        next_lanes = []
        for y in range(5):
            for x in range(5):
                current = moved[x + 5 * y]
                right = moved[(x + 1) % 5 + 5 * y]
                far = moved[(x + 2) % 5 + 5 * y]
                assert current is not None and right is not None and far is not None
                next_lanes.append(circuit.wxor(current, circuit.wand([bit ^ 1 for bit in right], far)))
        lanes = next_lanes
        lanes[0] = circuit.wxor(lanes[0], circuit.word(64, constant=constant))
    return circuit, lanes[:4]


def sha3_256_cost(rounds: int) -> int:
    """32-byte SHA3-256, including fixed suffix/padding and 256-bit squeeze."""
    circuit, outputs = _sha3_256_circuit(rounds)
    return circuit.live_gate_count(outputs)


def _blake3_circuit(
    rounds: int, *, message_bytes: int = 32,
) -> tuple[Circuit, list[list[int]]]:
    if message_bytes not in (32, 64):
        raise ValueError("BLAKE3 reference message must be 32 or 64 bytes")
    circuit = Circuit()
    cv = [circuit.word(32, constant=value) for value in BLAKE3_IV]
    variable_words = message_bytes // 4
    message = [circuit.word(32) for _ in range(variable_words)]
    message += [circuit.word(32, constant=0) for _ in range(16 - variable_words)]
    state = cv + [circuit.word(32, constant=value) for value in BLAKE3_IV[:4]]
    # counter=0 and CHUNK_START|CHUNK_END|ROOT=11.
    state += [circuit.word(32, constant=value) for value in (0, 0, message_bytes, 11)]

    def g(a: int, b: int, c: int, d: int, x: list[int], y: list[int]) -> None:
        state[a] = circuit.plus(state[a], state[b], x)
        state[d] = circuit.ror(circuit.wxor(state[d], state[a]), 16)
        state[c] = circuit.plus(state[c], state[d])
        state[b] = circuit.ror(circuit.wxor(state[b], state[c]), 12)
        state[a] = circuit.plus(state[a], state[b], y)
        state[d] = circuit.ror(circuit.wxor(state[d], state[a]), 8)
        state[c] = circuit.plus(state[c], state[d])
        state[b] = circuit.ror(circuit.wxor(state[b], state[c]), 7)

    for _ in range(rounds):
        g(0, 4, 8, 12, message[0], message[1])
        g(1, 5, 9, 13, message[2], message[3])
        g(2, 6, 10, 14, message[4], message[5])
        g(3, 7, 11, 15, message[6], message[7])
        g(0, 5, 10, 15, message[8], message[9])
        g(1, 6, 11, 12, message[10], message[11])
        g(2, 7, 8, 13, message[12], message[13])
        g(3, 4, 9, 14, message[14], message[15])
        message = [message[index] for index in PERMUTATION]
    outputs = [circuit.wxor(state[index], state[index + 8]) for index in range(8)]
    return circuit, outputs


def blake3_cost(rounds: int) -> int:
    """32-byte unkeyed BLAKE3 root hash through its first 256 output bits."""
    circuit, outputs = _blake3_circuit(rounds)
    return circuit.live_gate_count(outputs)


def blake3_64_byte_cost(rounds: int) -> int:
    """64-byte one-block BLAKE3 root hash through its first 256 output bits."""
    circuit, outputs = _blake3_circuit(rounds, message_bytes=64)
    return circuit.live_gate_count(outputs)


def reference_costs() -> dict[str, int]:
    result = {}
    for rounds in range(1, 65):
        result[f"sha256-r{rounds}"] = sha256_cost(rounds)
    for rounds in range(1, 25):
        result[f"sha3-256-r{rounds}"] = sha3_256_cost(rounds)
    for rounds in range(1, 8):
        result[f"blake3-r{rounds}"] = blake3_cost(rounds)
    if result["sha256-r39"] != 59073:
        raise AssertionError("SHA-256/39 no longer reproduces the trusted 59,073-gate reference")
    return result



def numerator_workload_costs() -> dict[str, dict[str, int]]:
    costs = {f"blake3-r{rounds}": blake3_64_byte_cost(rounds)
             for rounds in range(1, 8)}
    if costs["blake3-r3"] != 24004:
        raise AssertionError(
            "BLAKE3/3 64-byte workload no longer reproduces the trusted 24,004-gate cost")
    return {NUMERATOR_WORKLOAD_ID: costs}


def collision_gates_v2_model() -> dict:
    """Derive v2 without changing the paid-artifact-bound v1 bytes."""
    model = deepcopy(json.loads(MODEL_V1_PATH.read_text()))
    model["id"] = "collision-gates-v2"
    model["version"] = 2
    model["memory_scoring"] = (
        "Required and reviewed separately; hashsmash-gate-tm-v2 adds the existing "
        "one-MiB time-memory penalty at the Pareto boundary."
    )
    model["numerator_workloads"] = {
        NUMERATOR_WORKLOAD_ID: {
            "family": "blake3",
            "message": "One arbitrary 64-byte message.",
            "definition": (
                "Apply the selected prefix of BLAKE3 compression rounds to the "
                "single-block, single-chunk unkeyed root hash with standard IV, "
                "counter zero, block length 64 and CHUNK_START|CHUNK_END|ROOT flags. "
                "Retain the first 256 root-output bits."
            ),
            "role": (
                "Organizer-owned numerator workload cost only. It is not the "
                "normalization denominator."
            ),
        },
    }
    numerator_costs = numerator_workload_costs()
    model["numerator_workload_gate_costs"] = numerator_costs
    model["legacy_conversions"] = {
        LEGACY_CONVERSION_ID: {
            "source_cost_model_id": "collision-frontier-v5",
            "gate_ram_model_id": "gate-ram-256-v1",
            "word_bits": 256,
            "gate_cap_per_covered_primitive": 6375,
            "gate_ram_semantics": {
                "gate_basis": (
                    "Two-input AND, XOR and OR cost one; OR is implemented by De Morgan. "
                    "NOT, fixed wiring, fanout and fixed instruction scheduling are free."
                ),
                "parallelism": "Sum gate work across every bit lane and processor.",
                "memory_access": (
                    "A one-word load or store at an already supplied 256-bit address is "
                    "an ideal free oracle. Address calculation and control remain charged."
                ),
                "dispatch": (
                    "Fixed native instruction dispatch is free; this does not turn an "
                    "arbitrary function or interpreted instruction into one covered primitive."
                ),
                "randomness": (
                    "An independent uniform random256 supplies fresh input bits at zero gate "
                    "cost; seed expansion, sampling and rejection logic remain charged."
                ),
                "shift_counts": (
                    "Counts are unsigned 256-bit words. Rotations reduce modulo 256; logical "
                    "shifts at least 256 return zero; arithmetic right shifts use two's-complement "
                    "sign extension and saturate to the sign for counts at least 256."
                ),
            },
            "source_primitive_mappings": {
                "256-bit load or store": ["one-word-load256", "one-word-store256"],
                "addition/subtraction modulo 2^256": [
                    "add-mod-2^256", "subtract-mod-2^256"
                ],
                "bitwise AND/OR/XOR/NOT": ["and256", "or256", "xor256", "not256"],
                "shift or rotation": [
                    "fixed-shift256", "fixed-rotate256", "variable-rotate256",
                    "variable-logical-shift256", "variable-arithmetic-right-shift256"
                ],
                "comparison": [
                    "equal256", "not-equal256", "unsigned-order256", "signed-order256"
                ],
                "conditional branch": ["conditional-branch256"],
                "independent uniform random 256-bit word": [
                    "independent-uniform-random256"
                ],
            },
            "covered_primitives": [
                {"id": "and256", "gate_cap": 256},
                {"id": "or256", "gate_cap": 256},
                {"id": "xor256", "gate_cap": 256},
                {"id": "not256", "gate_cap": 0},
                {"id": "move256", "gate_cap": 0},
                {"id": "load-immediate256", "gate_cap": 0},
                {"id": "add-mod-2^256", "gate_cap": 1274},
                {"id": "subtract-mod-2^256", "gate_cap": 1274},
                {"id": "equal256", "gate_cap": 511},
                {"id": "not-equal256", "gate_cap": 511},
                {"id": "unsigned-order256", "gate_cap": 1021},
                {"id": "signed-order256", "gate_cap": 1021},
                {"id": "fixed-shift256", "gate_cap": 0},
                {"id": "fixed-rotate256", "gate_cap": 0},
                {"id": "variable-rotate256", "gate_cap": 6144},
                {"id": "variable-logical-shift256", "gate_cap": 6137},
                {"id": "variable-arithmetic-right-shift256", "gate_cap": 6375},
                {"id": "conditional-branch256", "gate_cap": 1532},
                {"id": "one-word-load256", "gate_cap": 0},
                {"id": "one-word-store256", "gate_cap": 0},
                {"id": "independent-uniform-random256", "gate_cap": 0},
            ],
            "excluded_operations": [
                "arbitrary Wasm operators",
                "arbitrary C operations",
                "Python operations",
                "big-integer or arbitrary-precision operations",
                "floating-point operations",
                "multiplication or division",
                "population count",
                "bulk memory operations",
                "computed-address work hidden inside a load or store",
                "an arbitrary function, runtime or interpreter call",
                "a complete hash or compression not named by target_macro_mappings",
            ],
            "source_reference_operation_costs": {
                f"blake3-r{rounds}": 222 + 208 * (rounds - 1)
                for rounds in range(1, 8)
            },
            "target_macro_mappings": {
                f"blake3-r{rounds}": {
                    "source_ledger_macro": (
                        "one arbitrary 64-byte, one-block, unkeyed BLAKE3 complete root hash"
                    ),
                    "numerator_workload_id": NUMERATOR_WORKLOAD_ID,
                    "gate_count": numerator_costs[NUMERATOR_WORKLOAD_ID][f"blake3-r{rounds}"],
                    "multiplicity": (
                        "Charge once per explicitly counted matching complete-hash call."
                    ),
                }
                for rounds in range(1, 8)
            },
            "arithmetic": {
                "symbols": {
                    "B": "converted absolute Boolean-gate upper bound",
                    "D": "selected_reference.gateCount, the canonical 32-byte denominator",
                    "N": "the mapped 64-byte numerator workload gate count",
                    "C": "the source target's reference_operation_cost",
                    "K": "gate_cap_per_covered_primitive, exactly 6375",
                    "H": "count of mapped target macros",
                    "W": "count of covered non-macro primitives",
                    "t": "retained source-model timeLog2 upper bound",
                },
                "direct_a": (
                    "B is the exact sum of non-overlapping organizer-supported direct gate "
                    "components; a mapped macro component may be H*N."
                ),
                "hybrid_a_c": "B <= sum(direct_gate_components) + H*N + K*W.",
                "conservative_c": (
                    "If H + W/C <= 2^t, then B/D <= max(N/D, K*C/D)*2^t and "
                    "timeLog2 <= t + log2(max(N, K*C)/D)."
                ),
                "denominator_rule": (
                    "D is never replaced by N. Numerator workload costs price matching "
                    "attack calls; only selected_reference prices one normalization unit."
                ),
            },
            "quantifier_preservation": (
                "Preserve the retained bound's pathwise, expectation or probability-tail "
                "quantifier and every success condition. Conversion may not strengthen it."
            ),
            "memory_treatment": (
                "Retain the reviewed resident code/advice/state/table bound and apply "
                "mib-floor-log2-v1 exactly once. Primitive circuits are hardware and their "
                "wires are not added to resident algorithm memory. A model that stores "
                "expanded gates or counts transient wires requires a separate memory bound."
            ),
            "eligibility": {
                "required_true_coverage_fields": [
                    "retainedOldBoundRevalidated",
                    "completePrimitiveInventoryVerified",
                    "completePhaseCoverageVerified",
                    "targetMacroMappingVerified",
                    "nonOverlappingLedgerVerified",
                    "memoryTreatmentVerified",
                ],
                "fail_closed_rules": [
                    "Every required coverage field must be explicitly true.",
                    "The source cost-model, target, workload and operation normalizer must match.",
                    "Every W operation must be one listed covered primitive after explicit lowering.",
                    "No excluded operation or phase may be hidden in H, W or a covered primitive.",
                    "Macro and primitive counts must be complete, nonnegative and non-overlapping.",
                    "Historical validity or acceptance does not establish old-bound revalidation.",
                    "The original probability, tail and expectation quantifiers must be preserved.",
                    "A memory-model mismatch requires a separate reviewed memory bound.",
                ],
            },
            "case_contract": {
                "field": "accounting_conversion",
                "context_source": "current_evidence.accounting_conversion",
                "history_derivation": "forbidden",
                "required_fields": [
                    "conversionId",
                    "sourceCostModelId",
                    "targetId",
                    "numeratorWorkloadId",
                    "sourceReferenceOperationCost",
                    "retainedOldBound",
                    "ledger",
                    "coverage",
                ],
                "retained_old_bound_fields": [
                    "timeLog2",
                    "quantifier",
                    "successProbability",
                ],
                "retained_old_bound_quantifiers": [
                    "pathwise",
                    "expectation",
                    "probability_tail",
                ],
                "ledger": {
                    "required_fields": [
                        "mode",
                        "targetMacroCount",
                        "coveredPrimitiveCount",
                        "directGateComponents",
                    ],
                    "direct_gate_component": {
                        "required_fields": [
                            "id",
                            "scope",
                            "gateWorkBound",
                            "evidence",
                            "assumptions",
                        ],
                        "additional_fields": "forbidden",
                    },
                    "modes": {
                        "direct_a": (
                            "directGateComponents is complete; legacy counts are null unless a "
                            "mapped H*N component is intentionally used."
                        ),
                        "split_hw": (
                            "targetMacroCount and coveredPrimitiveCount are exact nonnegative "
                            "integers for hybrid A/C; directGateComponents may add disjoint work."
                        ),
                        "aggregate_c": (
                            "Both counts are null and directGateComponents is empty; apply the "
                            "retainedOldBound.timeLog2 conservative-C formula."
                        ),
                    },
                },
                "coverage_fields": [
                    "retainedOldBoundRevalidated",
                    "completePrimitiveInventoryVerified",
                    "completePhaseCoverageVerified",
                    "targetMacroMappingVerified",
                    "nonOverlappingLedgerVerified",
                    "memoryTreatmentVerified",
                ],
            },
        },
    }
    return model

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true",
        help="compare generated costs and workload tables with both pinned models",
    )
    parser.add_argument(
        "--write-v2", action="store_true",
        help="write the deterministically derived collision-gates-v2 model",
    )
    args = parser.parse_args(argv)
    generated = reference_costs()
    if args.check and args.write_v2:
        parser.error("--check and --write-v2 are mutually exclusive")
    if args.check:
        model_v1 = json.loads(MODEL_V1_PATH.read_text())
        if model_v1.get("reference_gate_costs") != generated:
            print("generated reference gate costs do not match collision-gates-v1", file=sys.stderr)
            return 1
        model_v2 = json.loads(MODEL_V2_PATH.read_text())
        if model_v2 != collision_gates_v2_model():
            print("generated collision-gates-v2 model does not match pinned bytes", file=sys.stderr)
            return 1
    elif args.write_v2:
        MODEL_V2_PATH.write_text(json.dumps(collision_gates_v2_model(), indent=2) + "\n")
    else:
        print(json.dumps({
            "reference_gate_costs": generated,
            "numerator_workload_gate_costs": numerator_workload_costs(),
        }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
