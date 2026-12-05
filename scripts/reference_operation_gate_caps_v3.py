#!/usr/bin/env python3
"""Generate constructive operation-unit Boolean-gate caps, revision 3.

Integer bit-count entries are counted circuits. IEEE entries are explicit
constructive compositions of verified integer caps, not circuit counts.
Participant code is never imported or executed.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import random
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.reference_gate_costs import Circuit
from scripts import reference_operation_gate_caps as v2
from verifier.errors import VerificationError


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "scoring-policies/hashsmash-operation-gate-caps-v3.json"
WIDTHS = (8, 16, 32, 64, 256)
VECTOR_SEED = 20261123
VECTOR_COUNT = 32


def _or(circuit: Circuit, left: int, right: int) -> int:
    return circuit.band(left ^ 1, right ^ 1) ^ 1


def _or_all(circuit: Circuit, values: list[int]) -> int:
    result = 0
    for value in values:
        result = _or(circuit, result, value)
    return result


def _cost(circuit: Circuit, output: list[int]) -> int:
    return circuit.live_gate_count([output])


def popcount_circuit(width: int) -> tuple[Circuit, list[int]]:
    """Balanced tree of progressively wider ripple-carry additions."""
    circuit = Circuit()
    words = [[bit] for bit in circuit.word(width)]
    while len(words) > 1:
        following = []
        for index in range(0, len(words), 2):
            left = words[index]
            if index + 1 == len(words):
                following.append(left)
                continue
            right = words[index + 1]
            size = max(len(left), len(right)) + 1
            following.append(circuit.add(
                left + [0] * (size - len(left)),
                right + [0] * (size - len(right)),
            ))
        words = following
    return circuit, words[0][:math.ceil(math.log2(width + 1))]


def count_zero_circuit(width: int, *, trailing: bool) -> tuple[Circuit, list[int]]:
    """Linear priority encoder with a compact binary output."""
    circuit = Circuit()
    source = circuit.word(width)
    ordered = source if trailing else list(reversed(source))
    output_width = math.ceil(math.log2(width + 1))
    first_at = []
    seen = 0
    for bit in ordered:
        first_at.append(circuit.band(bit, seen ^ 1))
        seen = _or(circuit, seen, bit)
    zero = seen ^ 1
    outputs = []
    for output_bit in range(output_width):
        terms = [
            first for count, first in enumerate(first_at)
            if (count >> output_bit) & 1
        ]
        if (width >> output_bit) & 1:
            terms.append(zero)
        outputs.append(_or_all(circuit, terms))
    return circuit, outputs


def integer_caps(width: int) -> dict[str, int]:
    caps = v2.integer_caps(width)
    pop_c, pop_out = popcount_circuit(width)
    clz_c, clz_out = count_zero_circuit(width, trailing=False)
    caps.update({
        "clz": _cost(clz_c, clz_out),
        "ctz": _cost(clz_c, clz_out),
        "popcount": _cost(pop_c, pop_out),
    })
    return caps


def _formula(terms: list[tuple[int, str]]) -> dict:
    return {
        "formula": " + ".join(
            label if multiplier == 1 else f"{multiplier}*({label})"
            for multiplier, label in terms
        ),
        "terms": [
            {"multiplier": multiplier, "label": label}
            for multiplier, label in terms
        ],
    }


def floating_caps(name: str, total_width: int, exponent_width: int,
                  precision: int, integers: dict[str, dict[str, int]]) -> dict:
    """Compose a conventional unpack/operate/normalize/round implementation."""
    mantissa_width = total_width
    exp_width = 8 if exponent_width <= 8 else 16
    m, e, t = integers[str(mantissa_width)], integers[str(exp_width)], integers[str(total_width)]
    iterations = precision + 3
    values = {
        "unpack_classify":
            2 * e["equal"] + 2 * m["equal"] + m["select"] + e["select"],
        "align":
            e["unsigned_compare"] + e["subtract"]
            + m["variable_logical_shift"] + m["select"],
        "mantissa_add": m["add"],
        "mantissa_multiply": m["multiply"],
        "restoring_divide":
            iterations * (m["unsigned_compare"] + m["subtract"] + m["select"])
            + m["equal"],
        "restoring_sqrt":
            iterations * (m["unsigned_compare"] + m["subtract"] + m["select"]),
        "normalize": m["clz"] + m["variable_logical_shift"] + e["subtract"],
        "round": m["add"] + m["select"] + m["or"] + m["equal"],
        "special_case_selects": 4 * t["select"] + 4 * e["equal"],
    }
    formulas = {
        "unpack_classify": _formula([
            (2, f"equal[{exp_width}]"), (2, f"equal[{mantissa_width}]"),
            (1, f"select[{mantissa_width}]"), (1, f"select[{exp_width}]"),
        ]),
        "align": _formula([
            (1, f"unsigned_compare[{exp_width}]"),
            (1, f"subtract[{exp_width}]"),
            (1, f"variable_logical_shift[{mantissa_width}]"),
            (1, f"select[{mantissa_width}]"),
        ]),
        "mantissa_add": _formula([(1, f"add[{mantissa_width}]")]),
        "mantissa_multiply": _formula([(1, f"multiply[{mantissa_width}]")]),
        "restoring_divide": _formula([
            (iterations, (
                f"unsigned_compare[{mantissa_width}] + "
                f"subtract[{mantissa_width}] + select[{mantissa_width}]"
            )),
            (1, f"equal[{mantissa_width}]"),
        ]),
        "restoring_sqrt": _formula([
            (iterations, (
                f"unsigned_compare[{mantissa_width}] + "
                f"subtract[{mantissa_width}] + select[{mantissa_width}]"
            )),
        ]),
        "normalize": _formula([
            (1, f"clz[{mantissa_width}]"),
            (1, f"variable_logical_shift[{mantissa_width}]"),
            (1, f"subtract[{exp_width}]"),
        ]),
        "round": _formula([
            (1, f"add[{mantissa_width}]"), (1, f"select[{mantissa_width}]"),
            (1, f"or[{mantissa_width}]"), (1, f"equal[{mantissa_width}]"),
        ]),
        "special_case_selects": _formula([
            (4, f"select[{total_width}]"), (4, f"equal[{exp_width}]"),
        ]),
    }

    def compose(*components: str) -> dict:
        return {
            "cap": sum(values[item] for item in components),
            "formula": " + ".join(components),
            "components": list(components),
        }

    return {
        "format": name,
        "total_width": total_width,
        "exponent_width": exponent_width,
        "precision_bits": precision,
        "working_mantissa_width": mantissa_width,
        "restoring_iterations": iterations,
        "method": (
            "constructive analytic composition of verified integer circuit caps; "
            "not a counted floating-point circuit"
        ),
        "component_caps": values,
        "component_formulas": formulas,
        "operation_caps": {
            "add_subtract": compose(
                "unpack_classify", "unpack_classify", "align", "mantissa_add",
                "normalize", "round", "special_case_selects",
            ),
            "multiply": compose(
                "unpack_classify", "unpack_classify", "mantissa_multiply",
                "normalize", "round", "special_case_selects",
            ),
            "divide": compose(
                "unpack_classify", "unpack_classify", "restoring_divide",
                "normalize", "round", "special_case_selects",
            ),
            "sqrt": compose(
                "unpack_classify", "restoring_sqrt", "normalize", "round",
                "special_case_selects",
            ),
            "conversion": compose(
                "unpack_classify", "align", "normalize", "round",
                "special_case_selects",
            ),
        },
    }


def bulk_memory_cap(maximum_bytes: int, integers: dict[str, dict[str, int]]) -> dict:
    per_byte = (
        integers["8"]["select"] + integers["32"]["add"]
        + integers["64"]["select"]
    )
    return {
        "declared_maximum_bytes": maximum_bytes,
        "per_byte_cap": per_byte,
        "memory_copy_or_fill_cap": maximum_bytes * per_byte,
        "memory_grow_cap":
            maximum_bytes * per_byte + integers["32"]["unsigned_compare"],
        "formula": (
            "M*(select[8]+add[32]+wasm.control.branch); memory.grow "
            "additionally adds unsigned_compare[32]"
        ),
    }


def generated_policy() -> dict:
    integers = {str(width): integer_caps(width) for width in WIDTHS}
    integers["256"].update({
        "add": 1274, "subtract": 1274, "equal": 511, "not_equal": 511,
        "unsigned_compare": 1021, "signed_compare": 1021,
        "variable_rotate": 6144, "variable_logical_shift": 6137,
        "variable_arithmetic_shift": 6375,
    })
    control = {
        "branch": integers["64"]["select"],
        "br_table_per_target_bit": integers["64"]["select"],
        "select_i32": integers["32"]["select"],
        "select_i64": integers["64"]["select"],
        "call_return_overhead": integers["64"]["select"],
        "call_indirect_overhead":
            integers["64"]["unsigned_compare"] + integers["64"]["select"],
        "callee_bodies": "charged separately",
        "local_global_access": 0,
    }
    integer_control_max = max(
        value
        for width in ("32", "64")
        for value in integers[width].values()
        if isinstance(value, int)
    )
    integer_control_max = max(
        integer_control_max,
        *(value for value in control.values() if isinstance(value, int)),
    )
    return {
        "id": "hashsmash-operation-gate-caps-v3",
        "version": 3,
        "gate_basis": (
            "One per two-input AND or XOR; complements, constants, wiring and "
            "fanout are free."
        ),
        "lowering_principle": (
            "Each cap is an exhibited upper bound for some valid implementation "
            "of the same finite operation, not a claim about emitted machine code "
            "and not a conjectured minimum."
        ),
        "integer_caps_by_width": integers,
        "integer_constructions": {
            "clz_ctz": (
                "Verified linear priority encoder with running seen bit and "
                "ceil(log2(width+1))-bit result."
            ),
            "popcount":
                "Verified balanced tree of progressively wider ripple-carry adders.",
        },
        "legacy_word_ram_256": {
            "maximum_cap": 6375,
            "note": "The collision-frontier-v5 primitive caps remain exactly unchanged.",
        },
        "wasm": {
            "integer_widths": [32, 64],
            "integer_classes": (
                "Use integer_caps_by_width for arithmetic, logic, shifts, rotates, "
                "compares, eqz, mul, div, rem, clz, ctz, popcount, extend and wrap."
            ),
            "maximum_integer_or_control_cap_excluding_bulk_and_float":
                integer_control_max,
            "load_store": (
                "Charge the effective-address add; supplied-address data movement "
                "itself is wiring."
            ),
            "control": control,
            "floating_point": {
                "method": (
                    "constructive upper bounds composed from verified integer caps; "
                    "not verified floating-point circuits"
                ),
                "formats": {
                    "f32": floating_caps("binary32", 32, 8, 24, integers),
                    "f64": floating_caps("binary64", 64, 11, 53, integers),
                },
                "classes": (
                    "add/subtract, multiply, divide, sqrt and conversions, including "
                    "classification and IEEE exceptional-case selection"
                ),
            },
            "bulk_memory": {
                "construction": (
                    "For maximum M bytes, select each output byte and charge one "
                    "effective-address add and one control select per byte."
                ),
                "caps_by_declared_maximum_bytes": {
                    "65536": bulk_memory_cap(65536, integers),
                },
            },
        },
        "c_fixed_width_operators": {
            "widths": [8, 16, 32, 64],
            "mapping": (
                "Built-in fixed-width integer operators use integer_caps_by_width "
                "at the promoted semantic width; casts use extend/wrap. Floating "
                "operators use the matching constructive IEEE cap."
            ),
            "function_calls": (
                "No per-call body cap exists for library/user functions. Charge an "
                "exhibited body or stated lowering; otherwise that work is uncapped."
            ),
        },
        "unattributed_work": (
            "Use only the maximum cap among categories that cited source permits. "
            "Do not take the maximum over the whole table when source rules "
            "categories out."
        ),
        "generator": {
            "path": "scripts/reference_operation_gate_caps_v3.py",
            "vector_seed": VECTOR_SEED,
            "vectors_per_width": VECTOR_COUNT,
        },
    }


def verify_vectors() -> None:
    rng = random.Random(VECTOR_SEED)
    for width in WIDTHS:
        pop_c, pop_out = popcount_circuit(width)
        clz_c, clz_out = count_zero_circuit(width, trailing=False)
        ctz_c, ctz_out = count_zero_circuit(width, trailing=True)
        vectors = [0, 1, (1 << width) - 1, 1 << (width - 1)]
        vectors.extend(rng.getrandbits(width) for _ in range(VECTOR_COUNT))
        for value in vectors:
            clz = width if value == 0 else width - value.bit_length()
            ctz = width if value == 0 else (value & -value).bit_length() - 1
            if pop_c.evaluate_words([pop_out], [value], width)[0] != value.bit_count():
                raise VerificationError("popcount cap circuit vector mismatch")
            if clz_c.evaluate_words([clz_out], [value], width)[0] != clz:
                raise VerificationError("clz cap circuit vector mismatch")
            if ctz_c.evaluate_words([ctz_out], [value], width)[0] != ctz:
                raise VerificationError("ctz cap circuit vector mismatch")


def verify_compositions(policy: dict) -> None:
    for fmt in policy["wasm"]["floating_point"]["formats"].values():
        components = fmt["component_caps"]
        for operation in fmt["operation_caps"].values():
            if operation["cap"] != sum(components[x] for x in operation["components"]):
                raise VerificationError("floating-point cap composition mismatch")
            if not 1_000 <= operation["cap"] <= 100_000:
                raise VerificationError("floating-point constructive cap is implausible")
    bulk = policy["wasm"]["bulk_memory"]["caps_by_declared_maximum_bytes"]["65536"]
    if bulk["memory_copy_or_fill_cap"] != (
        bulk["declared_maximum_bytes"] * bulk["per_byte_cap"]
    ):
        raise VerificationError("bulk-memory cap composition mismatch")


def verify_policy() -> None:
    verify_vectors()
    policy = generated_policy()
    verify_compositions(policy)
    if not OUTPUT.exists() or json.loads(OUTPUT.read_text()) != policy:
        raise VerificationError("operation gate cap policy does not match generator")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.check and args.write:
        parser.error("--check and --write are mutually exclusive")
    policy = generated_policy()
    verify_compositions(policy)
    if args.write:
        OUTPUT.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n")
    elif args.check:
        verify_policy()
    else:
        print(json.dumps(policy, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
