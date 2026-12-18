#!/usr/bin/env python3
"""Generate the organizer operation-unit Boolean-gate cap table.

The integer entries are constructive upper bounds in the collision-gates
AND/XOR basis.  Floating-point entries deliberately use a much looser universal
truth-table construction, which is rigorous for the finite IEEE bit functions.
This organizer-only script never imports or executes participant code.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import random
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.reference_gate_costs import Circuit
from verifier.errors import VerificationError


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "scoring-policies/hashsmash-operation-gate-caps-v2.json"
WIDTHS = (8, 16, 32, 64, 256)
VECTOR_SEED = 20261123
VECTOR_COUNT = 32


def _or(circuit: Circuit, left: int, right: int) -> int:
    return circuit.band(left ^ 1, right ^ 1) ^ 1


def _mux(circuit: Circuit, condition: int, when_false: int, when_true: int) -> int:
    return circuit.xor(when_false, circuit.band(condition, circuit.xor(when_false, when_true)))


def _outputs_cost(circuit: Circuit, outputs: list[int]) -> int:
    return circuit.live_gate_count([outputs])


def add_cap(width: int) -> int:
    circuit = Circuit()
    return _outputs_cost(circuit, circuit.add(circuit.word(width), circuit.word(width)))


def equality_cap(width: int) -> int:
    circuit = Circuit()
    left, right = circuit.word(width), circuit.word(width)
    different = 0
    for a, b in zip(left, right):
        different = _or(circuit, different, circuit.xor(a, b))
    return _outputs_cost(circuit, [different ^ 1])


def select_cap(width: int) -> int:
    circuit = Circuit()
    condition = circuit.word(1)[0]
    left, right = circuit.word(width), circuit.word(width)
    return _outputs_cost(circuit, [_mux(circuit, condition, a, b) for a, b in zip(left, right)])


def unsigned_order_cap(width: int) -> int:
    circuit = Circuit()
    left, right = circuit.word(width), circuit.word(width)
    borrow = 0
    for a, b in zip(left, right):
        # Borrow from a-b: (~a & b) | (~(a^b) & borrow).
        borrow = _or(
            circuit,
            circuit.band(a ^ 1, b),
            circuit.band(circuit.xor(a, b) ^ 1, borrow),
        )
    return _outputs_cost(circuit, [borrow])


def variable_rotate_cap(width: int) -> int:
    circuit = Circuit()
    word = circuit.word(width)
    count = circuit.word(max(1, (width - 1).bit_length()))
    for stage, bit in enumerate(count):
        shifted = Circuit.ror(word, 1 << stage)
        word = [_mux(circuit, bit, a, b) for a, b in zip(word, shifted)]
    return _outputs_cost(circuit, word)


def multiply_cap(width: int) -> int:
    # Schoolbook multiplication: width partial-product rows and width-1
    # width-bit additions. Truncation modulo 2^width can only reduce this cost.
    return width * width + (width - 1) * add_cap(width)


def divide_cap(width: int) -> int:
    # Restoring unsigned division: one comparison, subtraction and select per
    # quotient bit, plus a zero-divisor test. Signed division/rem adds a
    # conservative four selects and two additions for sign handling.
    return width * (
        unsigned_order_cap(width) + add_cap(width) + select_cap(width)
    ) + equality_cap(width)


def popcount_cap(width: int) -> int:
    # Sum width one-bit words in a width-bit accumulator.
    return (width - 1) * add_cap(width)


def count_zero_cap(width: int) -> int:
    # A priority scan with a running seen bit and a width-bit selected result.
    return width * (2 + select_cap(width))


def truth_table_cap(input_bits: int, output_bits: int) -> int:
    # For each output, OR together at most 2^input_bits minterms. A minterm uses
    # at most input_bits-1 AND gates; complements are free.
    return output_bits * ((1 << input_bits) * max(1, input_bits - 1) + (1 << input_bits) - 1)


def integer_caps(width: int) -> dict[str, int]:
    add = add_cap(width)
    equal = equality_cap(width)
    order = unsigned_order_cap(width)
    select = select_cap(width)
    rotate = variable_rotate_cap(width)
    logical_shift = rotate + equality_cap(max(1, (width - 1).bit_length()))
    arithmetic_shift = logical_shift + select
    division = divide_cap(width)
    return {
        "and": width,
        "or": width,
        "xor": width,
        "not": 0,
        "add": add,
        "subtract": add,
        "equal": equal,
        "not_equal": equal,
        "unsigned_compare": order,
        "signed_compare": order + 2,
        "fixed_shift": 0,
        "fixed_rotate": 0,
        "variable_rotate": rotate,
        "variable_logical_shift": logical_shift,
        "variable_arithmetic_shift": arithmetic_shift,
        "select": select,
        "multiply": multiply_cap(width),
        "unsigned_divide": division,
        "unsigned_remainder": division,
        "signed_divide": division + 4 * select + 2 * add,
        "signed_remainder": division + 4 * select + 2 * add,
        "clz": count_zero_cap(width),
        "ctz": count_zero_cap(width),
        "popcount": popcount_cap(width),
        "extend": 0,
        "wrap": 0,
        "move": 0,
        "load_immediate": 0,
        "local_global_access": 0,
    }


def generated_policy() -> dict:
    integers = {str(width): integer_caps(width) for width in WIDTHS}
    # Preserve the already published 256-bit source-unit caps exactly.
    integers["256"].update({
        "add": 1274, "subtract": 1274, "equal": 511, "not_equal": 511,
        "unsigned_compare": 1021, "signed_compare": 1021,
        "variable_rotate": 6144, "variable_logical_shift": 6137,
        "variable_arithmetic_shift": 6375,
    })
    f32_binary = truth_table_cap(64, 32)
    f64_binary = truth_table_cap(128, 64)
    f32_unary = truth_table_cap(32, 32)
    f64_unary = truth_table_cap(64, 64)
    return {
        "id": "hashsmash-operation-gate-caps-v2",
        "version": 2,
        "gate_basis": "One per two-input AND or XOR; complements, constants, wiring and fanout are free.",
        "lowering_principle": (
            "Each cap is an exhibited upper bound for some valid implementation of the "
            "same finite operation, not a claim about the submitter's emitted machine code "
            "and not a conjectured minimum."
        ),
        "integer_caps_by_width": integers,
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
            "load_store": (
                "Charge the i32/i64 effective-address add at width 32 or 64; the supplied-"
                "address data movement itself is wiring."
            ),
            "control": {
                "branch": integers["64"]["select"],
                "br_table_per_target_bit": integers["64"]["select"],
                "select_i32": integers["32"]["select"],
                "select_i64": integers["64"]["select"],
                "call_return_overhead": integers["64"]["select"],
                "call_indirect_overhead": integers["64"]["unsigned_compare"] + integers["64"]["select"],
                "callee_bodies": "charged separately",
                "local_global_access": 0,
            },
            "floating_point": {
                "method": "rigorous universal truth-table upper bound; intentionally loose",
                "f32_binary": f32_binary,
                "f64_binary": f64_binary,
                "f32_unary_or_conversion": f32_unary,
                "f64_unary_or_conversion": f64_unary,
                "classes": "arithmetic, div, sqrt and conversions, including IEEE exceptional cases",
            },
            "bulk_memory": {
                "memory_copy_or_fill": (
                    "For declared maximum M bytes, cap by 8*M data-bit selections plus "
                    "M times the address/control cap for the module address width."
                ),
                "memory_grow": (
                    "For declared maximum M bytes, cap by the same full-memory construction "
                    "plus one address-width comparison; failure/success output included."
                ),
            },
        },
        "c_fixed_width_operators": {
            "widths": [8, 16, 32, 64],
            "mapping": (
                "Built-in fixed-width integer operators use integer_caps_by_width at the "
                "promoted semantic width; casts use extend/wrap. Floating operators use "
                "the matching IEEE caps."
            ),
            "function_calls": (
                "No per-call body cap exists for memcpy, qsort, malloc or any other "
                "library/user function. Charge an exhibited body or stated lowering; "
                "otherwise that work is uncapped."
            ),
        },
        "unattributed_work": (
            "Use only the maximum cap among categories that cited source permits. Do not "
            "take the maximum over the whole table when source rules categories out."
        ),
        "generator": {
            "path": "scripts/reference_operation_gate_caps.py",
            "vector_seed": VECTOR_SEED,
            "vectors_per_width": VECTOR_COUNT,
        },
    }


def verify_vectors() -> None:
    rng = random.Random(VECTOR_SEED)
    for width in (8, 16, 32, 64):
        mask = (1 << width) - 1
        add_c = Circuit()
        a, b = add_c.word(width), add_c.word(width)
        add_out = add_c.add(a, b)
        eq_c = Circuit()
        ea, eb = eq_c.word(width), eq_c.word(width)
        diff = 0
        for x, y in zip(ea, eb):
            diff = _or(eq_c, diff, eq_c.xor(x, y))
        eq_out = [[diff ^ 1]]
        for _ in range(VECTOR_COUNT):
            left, right = rng.getrandbits(width), rng.getrandbits(width)
            if add_c.evaluate_words([add_out], [left, right], width)[0] != (left + right) & mask:
                raise VerificationError("addition cap circuit vector mismatch")
            if eq_c.evaluate_words(eq_out, [left, right], width)[0] != int(left == right):
                raise VerificationError("equality cap circuit vector mismatch")


def verify_policy() -> None:
    verify_vectors()
    if not OUTPUT.exists() or json.loads(OUTPUT.read_text()) != generated_policy():
        raise VerificationError("operation gate cap policy does not match generator")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.check and args.write:
        parser.error("--check and --write are mutually exclusive")
    policy = generated_policy()
    if args.write:
        OUTPUT.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n")
    elif args.check:
        verify_policy()
    else:
        print(json.dumps(policy, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
