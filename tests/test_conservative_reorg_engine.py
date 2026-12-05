import hashlib
import json
from pathlib import Path
import unittest

from scripts import conservative_reorg_engine as engine
from verifier.errors import VerificationError


def literal(value):
    return {"op": "literal", "value": str(value)}


def multiply(*values):
    return {"op": "multiply", "args": list(values)}


def add(*values):
    return {"op": "add", "args": list(values)}


class ConservativeReorgEngineTests(unittest.TestCase):
    def citation(self, lines, line=1):
        return [{"line": line, "text_sha256": hashlib.sha256(
            lines[line - 1].encode()).hexdigest()}]

    def ledger(self, submission, target, accepted, categories, targets, direct, lines):
        accepted_value = engine.eval_expr(accepted)
        c_value = engine.target_constants(target)[0]
        return {
            "schema_version": "hashsmash-tightening-ledger-v1",
            "submission_id": submission,
            "target_id": target,
            "memory_log2_bytes": "20",
            "accepted_anchor": {
                "time_log2": engine.upward_log2_ratio(accepted_value, c_value),
            },
            "accepted_old_unit_total": accepted,
            "categories": [
                {**category, "citations": self.citation(lines)}
                for category in categories
            ],
            "target_compressions": {
                "count": targets, "citations": self.citation(lines),
            },
            "direct_gate_components": [
                {**component, "citations": self.citation(lines)}
                for component in direct
            ],
        }

    def test_floor_uses_exact_ceiling_and_upward_serialization(self):
        bound = engine.decimal_power_two_ceiling("101.5552", 6375 * 2812)
        self.assertEqual(
            engine.upward_log2_ratio(bound, 59073),
            "109.800579245613",
        )

    def test_power_of_two_ceiling_handles_integer_and_fractional_exponents(self):
        self.assertEqual(engine.decimal_power_two_ceiling("18"), 262144)
        self.assertEqual(engine.decimal_power_two_ceiling("18.0"), 262144)
        self.assertEqual(engine.decimal_power_two_ceiling("18", 3), 786432)
        self.assertEqual(engine.decimal_power_two_ceiling("0.5"), 2)
        self.assertEqual(engine.decimal_power_two_ceiling("18.5"), 370728)

    def test_risk_scan_records_matching_lines(self):
        matches = engine.risk_matches(
            ["Charge one executed Wasmtime fuel operator as one operation.",
             "ordinary integer work"],
            [],
        )
        self.assertEqual(
            {match["flag"] for match in matches},
            {"wasm_fuel", "operator_units"},
        )

    def test_risk_scan_includes_rebuilt_source_texts(self):
        matches = engine.risk_matches(
            ["ordinary proof line"],
            [],
            {
                "experiments/generator.py": (
                    "_cfg.consume_fuel=True\n"
                    "GCAP=575000\n"
                ),
            },
        )
        self.assertEqual({match["flag"] for match in matches}, {"wasm_fuel"})
        self.assertEqual(
            {match["source"] for match in matches},
            {"source:experiments/generator.py"},
        )

    def test_cap_identity_and_partition_are_strict(self):
        lines = ["accounting line"]
        ledger = self.ledger(
            "x", "sha256-r39", literal(10),
            [{
                "id": "ordinary", "count": literal(10),
                "cap": {"table": "integer_caps_by_width", "name": "add",
                        "width": 256, "value": 1274},
            }],
            literal(0), [], lines,
        )
        result = engine.evaluate_ledger(ledger, lines, "999")
        self.assertEqual(result["covered_old_unit_total"], "10")
        ledger["categories"][0]["cap"]["value"] = 1275
        with self.assertRaises(VerificationError):
            engine.evaluate_ledger(ledger, lines, "999")

    def test_old_word_ram_primitive_caps_are_named_and_strict(self):
        caps = json.loads(engine.CAPS_PATH.read_text())
        expected = {
            "conditional-branch256": 1532,
            "equal256": 511,
            "unsigned-order256": 1021,
            "add-mod-2^256": 1274,
            "variable-rotate256": 6144,
            "variable-logical-shift256": 6137,
            "variable-arithmetic-right-shift256": 6375,
            "independent-uniform-random256": 6375,
            "one-word-load256": 0,
            "one-word-store256": 0,
        }
        for name, value in expected.items():
            self.assertEqual(
                engine.resolve_cap({
                    "table": "old_word_ram_primitive_caps",
                    "name": name,
                    "width": None,
                    "value": value,
                }, caps),
                value,
            )

    def test_accepted_total_must_match_anchor_rounding_interval(self):
        lines = ["accounting line"]
        ledger = self.ledger(
            "x", "sha256-r39", literal(2812),
            [], literal(1), [], lines,
        )
        ledger["accepted_anchor"] = {"time_log2": "1.00"}
        with self.assertRaisesRegex(
            VerificationError, "accepted_old_unit_total does not match accepted anchor"
        ):
            engine.evaluate_ledger(ledger, lines, "999")

    def test_audited_sha256_ledgers(self):
        lines = ["audited proof line"]
        cap_ordinary = {"table": "old_word_ram_primitive_caps",
                        "name": "variable-rotate256", "width": None, "value": 6144}
        cap_random = {"table": "old_word_ram_primitive_caps",
                      "name": "independent-uniform-random256",
                      "width": None, "value": 6375}
        cap_generator = {"table": "pointer_dereference_caps_by_width",
                         "name": "store", "width": 32, "value": 28303}
        cases = [
            (
                "9993eaa8", 762275399377730730492917603366,
                350726977070760620486001578367944782459, 32, 64,
                {"op": "ceil_power_of_two", "exponent": "43"}, "124.972501",
            ),
            (
                "2ae904e3", 762275399377730730492917603366,
                352900182857217332559933358923708682263, 32, 64,
                {"op": "ceil_power_of_two", "exponent": "42.545"}, "124.981",
            ),
            (
                "022fed5e", 1935053517521326091190654730241,
                1012080500635223110840692577911591778473 + 2**51
                + 6 * 1935053517521326091190654730241
                + 8 * 780 * 1935053517521326091190654730241,
                8, 16, {"op": "ceil_power_of_two", "exponent": "36"},
                "126.352262738",
            ),
        ]
        for submission, batches, ordinary, attempts, randoms, target_count, expected in cases:
            generator = attempts * 575000 * batches
            random = randoms * batches
            ordinary_residual = ordinary - generator - random
            accepted = ordinary + engine.eval_expr(target_count) * 2812
            ledger = self.ledger(
                submission, "sha256-r39", literal(accepted),
                [
                    {"id": "ordinary", "count": literal(ordinary_residual), "cap": cap_ordinary},
                    {"id": "generator", "count": literal(generator), "cap": cap_generator},
                    {"id": "random", "count": literal(random), "cap": cap_random},
                ],
                target_count, [], lines,
            )
            result = engine.evaluate_ledger(ledger, lines, "999")
            self.assertLessEqual(abs(float(result["time_log2"]) - float(expected)), 0.001)

    def test_audited_blake3_ledger(self):
        lines = ["audited proof line"]
        r_count = {"op": "ceil_div",
                   "numerator": {"op": "ceil_power_of_two", "exponent": "243"},
                   "denominator": literal(8191)}
        r_value = engine.eval_expr(r_count)
        target_count = r_value * 8192 + 2
        residual = r_value * 22159360 + 2**20 + 2**16
        accepted = target_count * 638 + residual
        ledger = self.ledger(
            "9d85b4bf", "blake3-r3", literal(accepted),
            [], literal(target_count),
            [{
                "id": "audited-direct-categories",
                "covered_old_units": literal(residual),
                "gate_count": add(
                    literal(r_value * 33533337600),
                    literal(1274 * (2**20 + 2**16)),
                ),
            }],
            lines,
        )
        result = engine.evaluate_ledger(ledger, lines, "999")
        self.assertEqual(result["time_log2"], "250.663727918244")

    def test_schema_is_valid_json(self):
        path = Path("schemas/hashsmash-tightening-ledger-v1.schema.json")
        self.assertEqual(
            json.loads(path.read_text())["title"],
            "HashSmash deterministic tightening ledger v1",
        )


if __name__ == "__main__":
    unittest.main()
