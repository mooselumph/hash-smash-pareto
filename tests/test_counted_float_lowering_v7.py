"""Offline tests for the counted IEEE-754 programs, hash caps and the v7 cap table."""

import json
from pathlib import Path
import struct
import unittest
from unittest import mock

from scripts import counted_float_lowering_v7 as fp
from scripts import reference_library_hash_gate_caps_v1 as hashes
from scripts import reference_operation_gate_caps_v7 as caps_v7
from verifier.errors import VerificationError

ROOT = Path(__file__).resolve().parents[1]


def bits32(value):
    return int.from_bytes(struct.pack(">f", value), "big")


def bits64(value):
    return int.from_bytes(struct.pack(">d", value), "big")


class WordTests(unittest.TestCase):
    def test_words_refuse_data_dependent_python(self):
        word = fp.Word(1, 1)
        for use in (bool, int, lambda w: w + 1, lambda w: w == 1, lambda w: w < 1, lambda w: w >> 1,
                    lambda w: [0, 1][w], lambda w: w & 1):
            with self.assertRaises(TypeError):
                use(word)

    def test_variable_shifts_require_power_of_two_widths(self):
        program = fp.Program()
        with self.assertRaises(VerificationError):
            program.shl(fp.Word(1, 24), fp.Word(1, 5), 24)


class SemanticsTests(unittest.TestCase):
    def check(self, name, *inputs):
        output, _ = fp.run(name, *inputs)
        expected = fp.reference(name, *inputs)
        if isinstance(expected, tuple) and expected[0] == 1:
            output = (output[0], 0)  # a trapping conversion's value is undefined
        self.assertEqual(output, expected, (name, [hex(v) for v in inputs]))
        return output

    def test_every_operation_matches_the_reference_with_a_fixed_trace(self):
        for name in sorted(fp.operations()):
            with self.subTest(op=name):
                summary = fp.verify_operation(name, 24)
                self.assertGreater(summary["cap"], 0)

    def test_published_edge_semantics(self):
        nan32, nan64 = fp.F32.QNAN, fp.F64.QNAN
        self.assertEqual(self.check("f64.add", bits64(1.0), bits64(-1.0)), bits64(0.0))
        self.assertEqual(self.check("f64.add", bits64(-0.0), bits64(-0.0)), bits64(-0.0))
        self.assertEqual(self.check("f32.sub", bits32(float("inf")), bits32(float("inf"))), nan32)
        self.assertEqual(self.check("f64.mul", bits64(float("inf")), bits64(0.0)), nan64)
        self.assertEqual(self.check("f64.div", bits64(1.0), bits64(-0.0)), bits64(float("-inf")))
        self.assertEqual(self.check("f64.sqrt", bits64(-0.0)), bits64(-0.0))
        self.assertEqual(self.check("f64.sqrt", bits64(-1.0)), nan64)
        self.assertEqual(self.check("f32.min", bits32(0.0), bits32(-0.0)), bits32(-0.0))
        self.assertEqual(self.check("f32.max", bits32(-0.0), bits32(0.0)), bits32(0.0))
        self.assertEqual(self.check("f64.max", 0x7FF0000000000001, bits64(1.0)), nan64)
        self.assertEqual(self.check("f64.nearest", bits64(2.5)), bits64(2.0))
        self.assertEqual(self.check("f64.nearest", bits64(-0.5)), bits64(-0.0))
        self.assertEqual(self.check("f32.ceil", bits32(-0.25)), bits32(-0.0))
        self.assertEqual(self.check("f32.floor", bits32(-0.25)), bits32(-1.0))
        self.assertEqual(self.check("f32.demote_f64", bits64(3.4028235677973366e38)), bits32(float("inf")))
        self.assertEqual(self.check("f64.mul", bits64(2.0 ** -1022), bits64(0.5)), bits64(2.0 ** -1023))
        self.assertEqual(self.check("f64.fma", bits64(0.1), bits64(10.0), bits64(-1.0)), bits64(5.551115123125783e-17))
        self.assertEqual(self.check("i32.trunc_f64_s", bits64(-2147483648.9)), (0, 0x80000000))
        self.assertEqual(self.check("i32.trunc_f64_s", bits64(2147483648.0))[0], 1)
        self.assertEqual(self.check("i32.trunc_sat_f64_u", bits64(-3.0)), 0)
        self.assertEqual(self.check("i64.trunc_sat_f32_s", nan32), 0)
        self.assertEqual(self.check("f32.convert_i64_u", (1 << 64) - 1), bits32(1.8446744073709552e19))

    def test_verifier_detects_lowering_errors(self):
        """Sensitivity: plausible bugs in the shared rounding and alignment code are caught."""
        original_pack, original_sticky = fp.round_pack, fp.sticky_shr

        def no_sticky(p, x, amount):
            return p.shr(x, amount, x.width)

        cases = {"no sticky": ("sticky_shr", no_sticky)}
        for label, (attribute, replacement) in cases.items():
            with self.subTest(bug=label), mock.patch.object(fp, attribute, replacement), \
                    self.assertRaises(VerificationError):
                for name in ("f64.add", "f32.div", "f64.fma"):
                    fp.verify_operation(name, 400)

        def wrong_zero_sign(p, f, sign):
            return p.cat(p.const(0, 1), p.const(0, f.W - 1))

        with mock.patch.object(fp, "signed_zero", wrong_zero_sign), self.assertRaises(VerificationError):
            fp.verify_operation("f64.add", 50)
        self.assertIs(fp.round_pack, original_pack)
        self.assertIs(fp.sticky_shr, original_sticky)


class TableTests(unittest.TestCase):
    def test_hash_caps_match_verified_circuits(self):
        result = hashes.verify()
        self.assertEqual(result["sha256-compression"]["cap"], 115276)
        self.assertEqual(result["keccak-f1600-permutation"]["cap"], 153600)
        self.assertEqual(result["blake3-compression"]["cap"], 59115)

    def test_v7_table_extends_v6_unchanged_and_matches_generator(self):
        caps_v7.verify_policy(vectors=8)
        table = json.loads(caps_v7.OUTPUT.read_text())
        self.assertEqual(table["floating_point_caps"]["f64.lt"], json.loads(
            caps_v7.V6_OUTPUT.read_text())["wasm"]["floating_point"]["formats"]["f64"]["comparison_caps"]["lt"]["cap"])
        for name, row in table["floating_point_programs"]["operations"].items():
            self.assertEqual(table["floating_point_caps"][name], row["cap"])
            self.assertTrue(row["path_independent"])
        self.assertEqual(table["floating_point_programs"]["uncapped_operations"], [])


if __name__ == "__main__":
    unittest.main()
