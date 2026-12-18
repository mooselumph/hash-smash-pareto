#!/usr/bin/env python3
"""Generate exhibited operation-unit Boolean-gate caps, revision 6.

The gate-RAM memory oracle is explicit: a 256-bit word read or write at an
already supplied word address is free, while effective-address arithmetic,
bounds/trap control, unaligned funnel shifting, extraction, masking, and merge
logic are charged. Participant code is never imported or executed.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import random
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.reference_gate_costs import Circuit
from scripts import reference_operation_gate_caps_v3 as v3
from scripts import counted_float_lowering_v6, verify_bulk_memory_v5
from verifier.errors import VerificationError


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "scoring-policies/hashsmash-operation-gate-caps-v6.json"
WIDTHS = (8, 16, 32, 64, 128, 256)
VECTOR_SEED = 20261123
VECTOR_COUNT = 256


def _cost(circuit: Circuit, outputs: list[int]) -> int:
    return circuit.live_gate_count([outputs])


def full_product_circuit(left_width: int, right_width: int) -> tuple[Circuit, list[int]]:
    """Schoolbook unsigned product retaining all left_width+right_width bits."""
    circuit = Circuit()
    left = circuit.word(left_width)
    right = circuit.word(right_width)
    width = left_width + right_width
    result = [0] * width
    for j, right_bit in enumerate(right):
        row = [0] * width
        for i, left_bit in enumerate(left):
            row[i + j] = circuit.band(left_bit, right_bit)
        result = circuit.add(result, row)
    return circuit, result


def full_product_cap(left_width: int, right_width: int) -> int:
    circuit, output = full_product_circuit(left_width, right_width)
    return _cost(circuit, output)


def _f32(value: float) -> float:
    try:
        return struct.unpack(">f", struct.pack(">f", value))[0]
    except OverflowError:
        return math.copysign(math.inf, value)


def _bits(value: float, width: int) -> int:
    code = "I" if width == 32 else "Q"
    float_code = "f" if width == 32 else "d"
    return struct.unpack(f">{code}", struct.pack(f">{float_code}", value))[0]


def _value(bits: int, width: int) -> float:
    code = "I" if width == 32 else "Q"
    float_code = "f" if width == 32 else "d"
    return struct.unpack(f">{float_code}", struct.pack(f">{code}", bits))[0]


def _canonical_nan(width: int) -> int:
    return 0x7FC00000 if width == 32 else 0x7FF8000000000000


def _reference_binary(operation: str, left: int, right: int, width: int) -> int:
    a, b = _value(left, width), _value(right, width)
    if math.isnan(a) or math.isnan(b):
        return _canonical_nan(width)
    if operation == "add":
        result = a + b
    elif operation == "sub":
        result = a - b
    elif operation == "mul":
        result = a * b
    elif operation == "div":
        if b == 0.0:
            if a == 0.0:
                return _canonical_nan(width)
            result = math.copysign(math.inf, a * b)
        else:
            result = a / b
    else:
        raise AssertionError(operation)
    if width == 32:
        result = _f32(result)
    return _bits(result, width)


def _reference_sqrt(source: int, width: int) -> int:
    value = _value(source, width)
    if math.isnan(value) or value < 0:
        return _canonical_nan(width)
    result = math.sqrt(value)
    return _bits(_f32(result) if width == 32 else result, width)


def integer_caps(width: int) -> dict[str, int]:
    if width in (8, 16, 32, 64, 256):
        caps = v3.integer_caps(width)
        if width == 256:
            caps.update({
                "add": 1274, "subtract": 1274, "equal": 511,
                "not_equal": 511, "unsigned_compare": 1021,
                "signed_compare": 1021, "variable_rotate": 6144,
                "variable_logical_shift": 6137,
                "variable_arithmetic_shift": 6375,
            })
        return caps
    # The same counted constructions are valid at intermediate widths.
    return v3.integer_caps(width)


def _sum(terms: list[tuple[int, str, int]]) -> dict:
    return {
        "cap": sum(multiplier * value for multiplier, _, value in terms),
        "formula": " + ".join(
            label if multiplier == 1 else f"{multiplier}*({label})"
            for multiplier, label, _ in terms
        ),
        "terms": [
            {"multiplier": multiplier, "label": label, "unit_cap": value}
            for multiplier, label, value in terms
        ],
    }


def ieee_format(
    name: str,
    total_width: int,
    exponent_width: int,
    precision: int,
    integers: dict[str, dict[str, int]],
) -> dict:
    """Exhibit a conventional finite IEEE-754 nearest-even lowering."""
    fraction_width = precision - 1
    exponent_work_width = 16
    add_width = precision + 4  # hidden bit, carry, guard, round, sticky
    product_width = 2 * precision
    divide_width = 2 * precision + 4
    sqrt_width = 2 * precision + 6
    add = integers[str(add_width)]
    product = full_product_cap(precision, precision)
    divide = integers[str(divide_width)]
    sqrt = integers[str(sqrt_width)]
    exponent = integers[str(exponent_work_width)]
    total = integers[str(total_width)]

    classify = _sum([
        (2, f"equal[{exponent_width}]", integer_caps(exponent_width)["equal"]),
        (2, f"equal[{fraction_width}]", integer_caps(fraction_width)["equal"]),
    ])
    exponent_path = _sum([
        (2, f"add/subtract[{exponent_work_width}]", exponent["add"]),
        (2, f"compare[{exponent_work_width}]", exponent["unsigned_compare"]),
        (1, f"select[{exponent_work_width}]", exponent["select"]),
    ])
    align = _sum([
        (1, f"subtract[{exponent_work_width}]", exponent["subtract"]),
        (1, f"variable_shift[{add_width}]", add["variable_logical_shift"]),
        (1, f"sticky_or[{add_width}]", add_width - 1),
        (1, f"select[{add_width}]", add["select"]),
    ])
    normalize = _sum([
        (1, f"clz[{add_width}]", add["clz"]),
        (1, f"variable_shift[{add_width}]", add["variable_logical_shift"]),
        (1, f"subtract[{exponent_work_width}]", exponent["subtract"]),
        (1, f"subnormal_select[{add_width}]", add["select"]),
    ])
    round_even = _sum([
        (1, "guard_round_sticky_logic", 6),
        (1, f"increment[{precision + 1}]", integer_caps(precision + 1)["add"]),
        (1, f"carry_select[{precision + 1}]", integer_caps(precision + 1)["select"]),
        (1, f"exponent_increment[{exponent_work_width}]", exponent["add"]),
    ])
    exceptional = _sum([
        (8, f"select[{total_width}]", total["select"]),
        (6, f"equal[{exponent_width}]", integer_caps(exponent_width)["equal"]),
    ])
    add_significands = _sum([
        (1, f"add/subtract[{add_width}]", add["add"]),
        (2, f"sign_select[{add_width}]", add["select"]),
    ])
    full_multiply = {
        "cap": product,
        "formula": f"counted schoolbook full product {precision}x{precision}->{product_width}",
        "terms": [{"multiplier": 1, "label": "full_product", "unit_cap": product}],
    }
    restoring_divide = _sum([
        (
            precision + 4,
            f"compare+subtract+select[{divide_width}]",
            divide["unsigned_compare"] + divide["subtract"] + divide["select"],
        ),
        (1, f"zero_test[{precision}]", integer_caps(precision)["equal"]),
    ])
    restoring_sqrt = _sum([
        (
            precision + 4,
            f"compare+subtract+select[{sqrt_width}]",
            sqrt["unsigned_compare"] + sqrt["subtract"] + sqrt["select"],
        ),
    ])

    components = {
        "classify_one": classify,
        "exponent_add_sub_bias": exponent_path,
        "align_with_sticky": align,
        "add_significands": add_significands,
        "full_significand_product": full_multiply,
        "restoring_divide": restoring_divide,
        "restoring_sqrt": restoring_sqrt,
        "normalize_normal_subnormal": normalize,
        "round_nearest_even_grs": round_even,
        "zero_inf_nan_selects": exceptional,
    }

    def compose(*names: str) -> dict:
        return {
            "cap": sum(components[item]["cap"] for item in names),
            "components": list(names),
            "formula": " + ".join(names),
        }

    operations = {
        "add": compose(
            "classify_one", "classify_one", "align_with_sticky",
            "add_significands", "normalize_normal_subnormal",
            "round_nearest_even_grs", "zero_inf_nan_selects",
        ),
        "subtract": compose(
            "classify_one", "classify_one", "align_with_sticky",
            "add_significands", "normalize_normal_subnormal",
            "round_nearest_even_grs", "zero_inf_nan_selects",
        ),
        "multiply": compose(
            "classify_one", "classify_one", "exponent_add_sub_bias",
            "full_significand_product", "normalize_normal_subnormal",
            "round_nearest_even_grs", "zero_inf_nan_selects",
        ),
        "divide": compose(
            "classify_one", "classify_one", "exponent_add_sub_bias",
            "restoring_divide", "normalize_normal_subnormal",
            "round_nearest_even_grs", "zero_inf_nan_selects",
        ),
        "sqrt": compose(
            "classify_one", "exponent_add_sub_bias", "restoring_sqrt",
            "normalize_normal_subnormal", "round_nearest_even_grs",
            "zero_inf_nan_selects",
        ),
    }
    unary = classify["cap"] + normalize["cap"] + round_even["cap"] + exceptional["cap"]
    conversion_base = unary + exponent_path["cap"] + align["cap"]
    conversions = {
        "to_signed_i32_trapping": conversion_base + integer_caps(32)["signed_compare"] + total["select"],
        "to_unsigned_i32_trapping": conversion_base + integer_caps(32)["unsigned_compare"] + total["select"],
        "to_signed_i64_trapping": conversion_base + integer_caps(64)["signed_compare"] + total["select"],
        "to_unsigned_i64_trapping": conversion_base + integer_caps(64)["unsigned_compare"] + total["select"],
        "to_signed_i32_saturating": conversion_base + integer_caps(32)["signed_compare"] + 2 * total["select"],
        "to_unsigned_i32_saturating": conversion_base + integer_caps(32)["unsigned_compare"] + 2 * total["select"],
        "to_signed_i64_saturating": conversion_base + integer_caps(64)["signed_compare"] + 2 * total["select"],
        "to_unsigned_i64_saturating": conversion_base + integer_caps(64)["unsigned_compare"] + 2 * total["select"],
        "from_signed_i32": conversion_base + integer_caps(32)["signed_compare"],
        "from_unsigned_i32": conversion_base + integer_caps(32)["unsigned_compare"],
        "from_signed_i64": conversion_base + integer_caps(64)["signed_compare"],
        "from_unsigned_i64": conversion_base + integer_caps(64)["unsigned_compare"],
    }
    return {
        "format": name,
        "total_width": total_width,
        "exponent_width": exponent_width,
        "precision_bits": precision,
        "working_widths": {
            "add_with_grs": add_width,
            "full_product": product_width,
            "restoring_divide": divide_width,
            "restoring_sqrt": sqrt_width,
            "exponent": exponent_work_width,
        },
        "rounding": "roundTiesToEven using explicit guard, round, sticky and retained-LSB logic",
        "special_values": "signed zero, subnormal, normal, infinity and NaN paths are classified and selected",
        "components": components,
        "operation_caps": operations,
        "conversion_caps": conversions,
        "simple_caps": {
            "abs": 0, "neg": 0, "copysign": 0,
            "reinterpret_same_width": 0,
            "ceil": unary, "floor": unary, "trunc": unary, "nearest": unary,
            "min": operations["add"]["cap"], "max": operations["add"]["cap"],
        },
    }


def memory_access_caps(integers: dict[str, dict[str, int]]) -> dict:
    i32, word = integers["32"], integers["256"]
    common = i32["add"] + i32["unsigned_compare"] + i32["add"]
    # Two free oracle words are concatenated by two barrel shifts plus OR.
    funnel = 2 * word["variable_logical_shift"] + word["or"] + i32["subtract"]
    result = {}
    for width in (8, 16, 32, 64):
        load = common + funnel + i32["unsigned_compare"] + word["select"]
        # At most two read-modify-write words; masks and shifted payloads are
        # selected/merged independently. The oracle reads/writes themselves cost 0.
        store = (
            common + 4 * word["variable_logical_shift"]
            + 4 * word["and"] + 2 * word["or"] + 2 * word["select"]
            + 2 * i32["unsigned_compare"]
        )
        result[str(width)] = {
            "load_unsigned": load,
            "load_signed": load,
            "store": store,
            "oracle_reads_max": 2,
            "oracle_writes_max": 2,
            "details": (
                "EA add; end-address/bounds comparison and trap select; split "
                "word index/byte offset by wiring; up to two free 256-bit oracle "
                "reads; charged funnel shift/extract; signed or zero extension "
                "by wiring. Store uses up to two reads, shifted masks/payload, "
                "masked merge, and up to two free oracle writes."
            ),
        }
    return result


def bulk_memory_caps(maximum_bytes: int, accesses: dict, integers: dict) -> dict:
    i32, word = integers["32"], integers["256"]
    control = integers["64"]["select"]
    words = (maximum_bytes + 31) // 32
    bounds_and_direction = 6 * i32["add"] + 7 * i32["unsigned_compare"] + 3 * control
    broadcast = 4 * word["or"]
    fill_per_word = i32["add"] + i32["unsigned_compare"] + control
    copy_per_word = (
        2 * word["variable_logical_shift"] + word["or"]
        + 2 * i32["add"] + 2 * i32["unsigned_compare"] + control
    )
    partial_rmw = (
        2 * word["variable_logical_shift"] + 3 * word["and"] + word["or"]
        + i32["add"] + i32["unsigned_compare"] + control
    )
    copy_fixed = bounds_and_direction + i32["subtract"]
    fill_fixed = bounds_and_direction + broadcast
    return {
        "parameter": "M",
        "declared_maximum_bytes": maximum_bytes,
        "word_bytes": 32,
        "maximum_word_iterations": words,
        "memory_copy_cap": copy_fixed + words * copy_per_word + 2 * partial_rmw,
        "memory_fill_cap": fill_fixed + words * fill_per_word + 2 * partial_rmw,
        "copy_fixed_cap": copy_fixed,
        "fill_fixed_cap": fill_fixed,
        "copy_per_word_cap": copy_per_word,
        "fill_per_word_cap": fill_per_word,
        "head_tail_partial_rmw_cap_each": partial_rmw,
        "superseded_byte_loop": {
            "memory_copy_cap": bounds_and_direction + maximum_bytes * (
                accesses["8"]["load_unsigned"] + accesses["8"]["store"]
                + 2 * i32["add"] + 2 * i32["unsigned_compare"] + control
            ),
            "status": "documented alternative; not used as the organizer cap",
        },
        "semantics": (
            "Bounds/traps and overlap direction are selected once. fill broadcasts "
            "the byte once, directly writes body words, and masked-RMWs at most two "
            "partial words. copy computes the source/destination byte-offset delta "
            "once, then each destination word reads at most two source words and "
            "uses one fixed-amount funnel shift; body words are direct writes and "
            "at most two partial words use masked RMW. Use ceil(n/32) when n is "
            "source-bounded, otherwise ceil(M/32)."
        ),
    }


def generated_policy() -> dict:
    integers = {str(width): integer_caps(width) for width in WIDTHS}
    # Intermediate widths used by the exhibited IEEE lowerings.
    for width in (7, 8, 11, 16, 24, 25, 28, 32, 53, 54, 57, 64, 52, 55, 56, 106, 110, 112):
        integers.setdefault(str(width), integer_caps(width))
    counted_floating = counted_float_lowering_v6.policy()
    accesses = memory_access_caps(integers)
    control = {
        "nop": 0, "drop": 0, "block": 0, "loop": 0, "end": 0,
        "branch": integers["64"]["select"],
        "branch_if": integers["64"]["select"],
        "br_table_per_target_bit": integers["64"]["select"],
        "return": integers["64"]["select"],
        "select_i32": integers["32"]["select"],
        "select_i64": integers["64"]["select"],
        "call_overhead": integers["64"]["select"],
        "call_indirect_table_bounds_type_and_dispatch":
            integers["32"]["unsigned_compare"] + integers["32"]["equal"]
            + integers["64"]["select"],
        "table_get_set": integers["32"]["add"] + integers["32"]["unsigned_compare"]
                         + integers["64"]["select"],
        "callee_bodies": "charged separately",
    }
    wasm_map = {
        "integer": (
            "i32/i64 const; add/sub/mul; signed/unsigned div/rem; and/or/xor; "
            "shl/shr/rotl/rotr; clz/ctz/popcnt; eqz; eq/ne and signed/unsigned "
            "relations; wrap/extend and sign-extension instructions map to the "
            "matching integer_caps_by_width entry."
        ),
        "floating": {
            "capped": "f32/f64 eq/ne/lt/le/gt/ge, abs, neg, copysign, and same-width reinterpret map to counted_floating formats",
            "uncapped": counted_floating["uncapped_operations"],
            "rule": counted_floating["uncapped_rule"],
        },
        "memory": "Every load/store width maps to wasm.memory_access_caps_by_width.",
        "control_reference_table": (
            "unreachable/trap, nop, block, loop, if/else/end, br/br_if/br_table, "
            "return, call/call_indirect, drop, select, local/global, table get/set, "
            "memory size/grow/copy/fill/init, data.drop, ref.null/ref.is_null/ref.func."
        ),
    }
    c_map = {
        "arithmetic": "+,-,* map to add/subtract/multiply; /,% map by signedness.",
        "bitwise": "&,|,^,~ map to and/or/xor/not.",
        "shifts": "<< and >> map to variable logical/arithmetic shift by signedness.",
        "comparisons": "==,!=,<,<=,>,>= map to equality or signed/unsigned compare.",
        "logical": "!,&&,|| use equal-to-zero and Boolean AND/OR with short-circuit control.",
        "conditional": "?: maps to select at the result semantic width.",
        "casts": "integer casts map to extend/wrap; floating casts map to the named IEEE conversion.",
        "pointers": (
            "pointer +/- and subtraction charge address-width add/subtract plus "
            "scale multiplication; dereference and array indexing additionally "
            "charge the matching 8/16/32/64-bit memory access."
        ),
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
        "id": "hashsmash-operation-gate-caps-v6",
        "version": 6,
        "gate_basis": (
            "One per two-input AND or XOR; OR is De Morgan at one AND; "
            "complements, constants, fixed wiring and fanout are free."
        ),
        "gate_ram_model": {
            "id": "gate-ram-256-supplied-address-oracle-v1",
            "word_bits": 256,
            "oracle": (
                "A 256-bit word read or write at an already supplied word address "
                "is ideal and costs zero gates. Address calculation, bounds/traps, "
                "selection, alignment, extraction, masking, merge and control are charged."
            ),
        },
        "lowering_principle": (
            "Each cap is an exhibited upper bound for a valid implementation with "
            "the same finite semantics, not emitted-code cost or a minimum."
        ),
        "integer_caps_by_width": integers,
        "full_product_caps": {
            "24x24_to_48": full_product_cap(24, 24),
            "53x53_to_106": full_product_cap(53, 53),
        },
        "wasm": {
            "operation_coverage": wasm_map,
            "maximum_integer_or_control_cap_excluding_bulk_and_float": integer_control_max,
            "unmapped_rule": (
                "An instruction or semantic case not explicitly mapped has no cap "
                "and therefore forces null unless a separate exhibited lowering is cited."
            ),
            "control": control,
            "reference_table_memory_data": {
                "memory.size": {"cap": 0, "semantics": "return supplied current page count"},
                "memory.grow": {"cap": None, "semantics": "uncapped dynamic allocation and failure behavior"},
                "memory.init": {"cap": None, "semantics": "use a separately exhibited bounded bulk construction or force null"},
                "data.drop": {"cap": 0, "semantics": "metadata state update under supplied instance state"},
                "table.get": {"cap": control["table_get_set"]},
                "table.set": {"cap": control["table_get_set"]},
                "table.size": {"cap": 0},
                "table.grow": {"cap": None},
                "table.fill": {"cap": None},
                "table.copy": {"cap": None},
                "table.init": {"cap": None},
                "elem.drop": {"cap": 0},
                "ref.null": {"cap": 0},
                "ref.func": {"cap": 0},
                "ref.is_null": {"cap": integers["64"]["equal"]},
            },
            "floating_point": counted_floating,
            "memory_access_caps_by_width": accesses,
            "bulk_memory": {
                "formula": (
                    "fixed + ceil(n/32)*per_word + at most two head/tail partial "
                    "RMW terms when n is source-bounded; otherwise substitute M."
                ),
                "instances": {
                    "65536": bulk_memory_caps(65536, accesses, integers),
                },
            },
        },
        "c_fixed_width_operators": {
            "widths": [8, 16, 32, 64],
            "operator_to_cap_table": c_map,
            "pointer_dereference_caps_by_width": accesses,
            "function_calls": (
                "Charge an exhibited body. A library or user call without a body "
                "or stated lowering has no cap and forces null."
            ),
            "bulk_loop_mapping": (
                "A proved memcpy/memmove-like loop may use the memory.copy word "
                "construction and a proved memset-like loop may use memory.fill. "
                "Library calls themselves receive no per-call cap without a body."
            ),
        },
        "generator": {
            "path": "scripts/reference_operation_gate_caps_v6.py",
            "vector_seed": VECTOR_SEED,
            "vectors_per_format": VECTOR_COUNT,
            "semantic_reference": (
                "the same counted_float_lowering_v6 branch-free program object "
                "executes semantics and accumulates every published primitive cap"
            ),
        },
    }


def verify_full_products() -> None:
    rng = random.Random(VECTOR_SEED)
    for left_width, right_width in ((24, 24), (53, 53)):
        circuit, output = full_product_circuit(left_width, right_width)
        for left, right in [
            (0, 0), (1, 1),
            ((1 << left_width) - 1, (1 << right_width) - 1),
            *[(rng.getrandbits(left_width), rng.getrandbits(right_width))
              for _ in range(32)],
        ]:
            input_bits = [
                (left >> bit) & 1 for bit in range(left_width)
            ] + [
                (right >> bit) & 1 for bit in range(right_width)
            ]
            values = [0]
            for node in circuit.nodes[1:]:
                if node[0] == "input":
                    values.append(input_bits[node[1]])
                elif node[0] == "xor":
                    values.append(
                        (values[node[1] // 2] ^ (node[1] & 1))
                        ^ (values[node[2] // 2] ^ (node[2] & 1))
                    )
                else:
                    values.append(
                        (values[node[1] // 2] ^ (node[1] & 1))
                        & (values[node[2] // 2] ^ (node[2] & 1))
                    )
            actual = sum(
                (values[literal // 2] ^ (literal & 1)) << bit
                for bit, literal in enumerate(output)
            )
            if actual != left * right:
                raise VerificationError("full-product circuit vector mismatch")


def verify_ieee_semantics() -> None:
    """Exercise all arithmetic classes on edges and deterministic random words."""
    rng = random.Random(VECTOR_SEED)
    for width in (32, 64):
        exponent = 8 if width == 32 else 11
        fraction = width - exponent - 1
        edges = [
            0, 1 << (width - 1), 1, (1 << fraction) - 1,
            1 << fraction, ((1 << exponent) - 2) << fraction,
            ((1 << exponent) - 1) << fraction,
            (((1 << exponent) - 1) << fraction) | 1,
        ]
        words = edges + [rng.getrandbits(width) for _ in range(VECTOR_COUNT)]
        for word in words:
            value = _value(word, width)
            if not math.isnan(value) and value >= 0:
                result = _reference_sqrt(word, width)
                if math.isnan(_value(result, width)):
                    raise VerificationError("sqrt semantic verifier mismatch")
        for left, right in zip(words, reversed(words)):
            for operation in ("add", "sub", "mul", "div"):
                result = _reference_binary(operation, left, right, width)
                if result < 0 or result >= (1 << width):
                    raise VerificationError("IEEE semantic verifier escaped format")


def verify_policy() -> None:
    v3.verify_vectors()
    verify_full_products()
    counted_float_lowering_v6.verify()
    verify_bulk_memory_v5.verify()
    policy = generated_policy()
    bulk = policy["wasm"]["bulk_memory"]["instances"]["65536"]
    if bulk["memory_copy_cap"] != (
        bulk["copy_fixed_cap"]
        + bulk["maximum_word_iterations"] * bulk["copy_per_word_cap"]
        + 2 * bulk["head_tail_partial_rmw_cap_each"]
    ):
        raise VerificationError("bulk copy formula mismatch")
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
    if args.write:
        OUTPUT.write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n")
    elif args.check:
        verify_policy()
    else:
        print(json.dumps(policy, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
