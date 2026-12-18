#!/usr/bin/env python3
"""Counted branch-free IEEE operations whose execution is their published cap."""

from __future__ import annotations

from pathlib import Path
import random
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import reference_operation_gate_caps_v3 as primitives
from verifier.errors import VerificationError


SEED = 20261123
RANDOM_VECTORS = 2048
CAPS = {
    width: primitives.integer_caps(width)
    for width in (1, 8, 11, 23, 32, 52, 64)
}


class Program:
    def __init__(self):
        self.count = 0
        self.trace = []

    def _charge(self, width, operation):
        cap = CAPS[width][operation]
        self.count += cap
        self.trace.append([width, operation, cap])

    def band(self, a, b, width):
        self._charge(width, "and")
        return (a & b) & ((1 << width) - 1)

    def bor(self, a, b, width):
        self._charge(width, "or")
        return (a | b) & ((1 << width) - 1)

    def bxor(self, a, b, width):
        self._charge(width, "xor")
        return (a ^ b) & ((1 << width) - 1)

    def equal(self, a, b, width):
        self._charge(width, "equal")
        return int(a == b)

    def less(self, a, b, width):
        self._charge(width, "unsigned_compare")
        return int(a < b)

    def select(self, condition, when_true, when_false, width):
        self._charge(width, "select")
        return (when_false, when_true)[int(bool(condition))]


def fields(width):
    return (8, 23) if width == 32 else (11, 52)


def compare_all(left, right, width):
    """Execute one fixed trace and return all six Wasm floating comparisons."""
    exponent_width, fraction_width = fields(width)
    sign_mask = 1 << (width - 1)
    magnitude_mask = sign_mask - 1
    exponent_mask = (1 << exponent_width) - 1
    fraction_mask = (1 << fraction_width) - 1
    p = Program()
    left_magnitude = p.band(left, magnitude_mask, width)
    right_magnitude = p.band(right, magnitude_mask, width)
    left_exponent = (left >> fraction_width) & exponent_mask
    right_exponent = (right >> fraction_width) & exponent_mask
    left_fraction = left & fraction_mask
    right_fraction = right & fraction_mask
    left_exp_all = p.equal(left_exponent, exponent_mask, exponent_width)
    right_exp_all = p.equal(right_exponent, exponent_mask, exponent_width)
    left_frac_zero = p.equal(left_fraction, 0, fraction_width)
    right_frac_zero = p.equal(right_fraction, 0, fraction_width)
    left_nan = p.band(left_exp_all, p.bxor(left_frac_zero, 1, 1), 1)
    right_nan = p.band(right_exp_all, p.bxor(right_frac_zero, 1, 1), 1)
    any_nan = p.bor(left_nan, right_nan, 1)
    ordered = p.bxor(any_nan, 1, 1)
    bits_equal = p.equal(left, right, width)
    both_zero = p.band(
        p.equal(left_magnitude, 0, width),
        p.equal(right_magnitude, 0, width),
        1,
    )
    equal = p.band(ordered, p.bor(bits_equal, both_zero, 1), 1)
    left_sign = (left >> (width - 1)) & 1
    right_sign = (right >> (width - 1)) & 1
    sign_diff = p.bxor(left_sign, right_sign, 1)
    magnitude_lt = p.less(left_magnitude, right_magnitude, width)
    magnitude_gt = p.less(right_magnitude, left_magnitude, width)
    same_sign_lt = p.select(left_sign, magnitude_gt, magnitude_lt, 1)
    different_sign_lt = p.band(left_sign, p.bxor(both_zero, 1, 1), 1)
    less = p.band(
        ordered,
        p.select(sign_diff, different_sign_lt, same_sign_lt, 1),
        1,
    )
    greater = p.band(ordered, p.band(p.bxor(equal, 1, 1), p.bxor(less, 1, 1), 1), 1)
    return {
        "eq": equal,
        "ne": p.bxor(equal, 1, 1),
        "lt": less,
        "le": p.bor(less, equal, 1),
        "gt": greater,
        "ge": p.bor(greater, equal, 1),
    }, p


def transform(operation, left, width, right=0):
    sign_mask = 1 << (width - 1)
    magnitude_mask = sign_mask - 1
    p = Program()
    if operation == "abs":
        result = p.band(left, magnitude_mask, width)
    elif operation == "neg":
        result = p.bxor(left, sign_mask, width)
    elif operation == "copysign":
        result = p.bor(
            p.band(left, magnitude_mask, width),
            p.band(right, sign_mask, width),
            width,
        )
    elif operation == "reinterpret_same_width":
        result = left
    else:
        raise VerificationError(f"unsupported counted float transform: {operation}")
    return result, p


UNCAPPED = [
    "add", "sub", "mul", "div", "sqrt", "min", "max",
    "ceil", "floor", "trunc", "nearest",
    "promote_f32_to_f64", "demote_f64_to_f32",
    "i32.trunc_f32_s/u", "i32.trunc_f64_s/u",
    "i64.trunc_f32_s/u", "i64.trunc_f64_s/u",
    "i32.trunc_sat_f32_s/u", "i32.trunc_sat_f64_s/u",
    "i64.trunc_sat_f32_s/u", "i64.trunc_sat_f64_s/u",
    "f32.convert_i32_s/u", "f32.convert_i64_s/u",
    "f64.convert_i32_s/u", "f64.convert_i64_s/u",
]


def policy():
    formats = {}
    for width, name in ((32, "f32"), (64, "f64")):
        _, comparison_program = compare_all(0, 0, width)
        simple = {}
        for operation in ("abs", "neg", "copysign", "reinterpret_same_width"):
            _, program = transform(operation, 0, width, 0)
            simple[operation] = {
                "cap": program.count,
                "trace": program.trace,
                "path_independent": True,
            }
        formats[name] = {
            "width": width,
            "comparison_caps": {
                operation: {
                    "cap": comparison_program.count,
                    "trace": comparison_program.trace,
                    "path_independent": True,
                }
                for operation in ("eq", "ne", "lt", "le", "gt", "ge")
            },
            "simple_caps": simple,
        }
    return {
        "method": "counted branch-free primitive programs",
        "formats": formats,
        "uncapped_operations": UNCAPPED,
        "uncapped_rule": "must use another exhibited lowering or force null",
    }


def _value(word, width):
    return struct.unpack(">f" if width == 32 else ">d", word.to_bytes(width // 8, "big"))[0]


def verify():
    rng = random.Random(SEED)
    published = policy()
    for width in (32, 64):
        exponent_width, fraction_width = fields(width)
        edges = [
            0, 1 << (width - 1), 1, (1 << fraction_width) - 1,
            1 << fraction_width, ((1 << exponent_width) - 2) << fraction_width,
            ((1 << exponent_width) - 1) << fraction_width,
            (((1 << exponent_width) - 1) << fraction_width) | 1,
        ]
        words = edges + [rng.getrandbits(width) for _ in range(RANDOM_VECTORS)]
        expected_count = None
        for left, right in zip(words, reversed(words)):
            result, program = compare_all(left, right, width)
            a, b = _value(left, width), _value(right, width)
            expected = {
                "eq": a == b, "ne": a != b, "lt": a < b,
                "le": a <= b, "gt": a > b, "ge": a >= b,
            }
            if result != {key: int(value) for key, value in expected.items()}:
                raise VerificationError(f"counted f{width} comparison mismatch")
            expected_count = program.count if expected_count is None else expected_count
            if program.count != expected_count:
                raise VerificationError("floating comparison count is path-dependent")
            for operation in ("abs", "neg", "copysign", "reinterpret_same_width"):
                actual, counted = transform(operation, left, width, right)
                sign_mask = 1 << (width - 1)
                magnitude_mask = sign_mask - 1
                reference = {
                    "abs": left & magnitude_mask,
                    "neg": left ^ sign_mask,
                    "copysign": (left & magnitude_mask) | (right & sign_mask),
                    "reinterpret_same_width": left,
                }[operation]
                if actual != reference:
                    raise VerificationError(f"counted f{width} {operation} mismatch")
                if counted.count != published["formats"][f"f{width}"]["simple_caps"][operation]["cap"]:
                    raise VerificationError("floating transform count is path-dependent")


if __name__ == "__main__":
    verify()
