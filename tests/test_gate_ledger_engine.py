"""Offline tests for the deterministic gate-ledger engine; no provider or participant execution."""

from copy import deepcopy
import json
from pathlib import Path
import unittest

from pareto.gate_ledger import track_for as gate_track_for

from scripts import conservative_reorg_engine as d23
from scripts import gate_ledger_engine as engine
from tests import gate_ledger_fixtures as fx
from verifier.errors import VerificationError

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "pareto/examples/sha3-256-r13-gate-ledger-example.json"
EXAMPLE_PROOF = Path(
    "/home/rraynor/.eigen-os/thread-storage/thr_tcwqb9gadu/offline-reorg/tighten-round2/F0003/"
    "dad704b9-211f-49fc-bd00-d9dea0252b8f.proof.txt"
)
EXAMPLE_BOUND = json.loads(EXAMPLE.read_text())["totals"]


class EngineTests(unittest.TestCase):
    def test_exact_bound_and_upward_time(self):
        value = fx.ledger()
        result = engine.evaluate(value, fx.lines())
        # The random word is 0 under the published gate table; K prices the rest.
        expected = 1099511627776 * (1000 * 256 + 200 * 1532) + 0 + 5000 * 6375
        self.assertEqual(result["absolute_gate_work_bound"], str(expected))
        self.assertEqual(result["denominator_gate_count"], 20308)
        self.assertEqual(result["time_log2"], d23.upward_log2_ratio(expected, 20308))
        self.assertEqual(result["normalized_time_memory_log2"], result["time_log2"])
        self.assertEqual(sum(int(row["gates"]) for row in result["rows"]), expected)

    def test_memory_penalty_and_target_compressions_at_registered_n(self):
        value = deepcopy(fx.ledger(memory="24.5"))
        value["target_compressions"] = {"count": fx.literal(3), "citations": fx.cite(6)}
        value = fx.finalize(value)
        result = engine.evaluate(value, fx.lines())
        base = int(fx.ledger()["totals"]["absolute_gate_work_bound"])
        self.assertEqual(int(result["absolute_gate_work_bound"]), base + 3 * 24004)
        self.assertEqual(result["normalized_time_memory_log2"], d23.decimal_add(result["time_log2"], "4.5"))

    def test_declared_totals_and_claim_must_equal_engine(self):
        value = fx.ledger()
        for field, wrong in (("absolute_gate_work_bound", "12345"), ("time_log2", "44.791476524192")):
            mutated = deepcopy(value)
            mutated["totals"][field] = wrong
            with self.subTest(field=field), self.assertRaisesRegex(VerificationError, "engine result"):
                engine.evaluate(mutated, fx.lines())
        result = engine.evaluate(value, fx.lines())
        from pareto.targets import track_for
        claim = fx.gate_claim(gate_track_for("blake3", 3), value)
        engine.check_claim(result, claim, family="blake3", rounds=3)
        for key, wrong in (("time_log2", claim["claim"]["time_log2"] - 1e-9), ("memory_log2_bytes", 21.0),
                           ("time_unit", "target-compressions")):
            bad = deepcopy(claim)
            bad["claim"][key] = wrong
            with self.subTest(claim=key), self.assertRaises(VerificationError):
                engine.check_claim(result, bad, family="blake3", rounds=3)
        with self.assertRaisesRegex(VerificationError, "selected target"):
            engine.check_claim(result, claim, family="blake3", rounds=4)

    def test_cap_identity_and_citation_hash_failures(self):
        cases = {
            "value mismatch": lambda v: v["categories"][0]["cap"].update(value=255),
            "unknown name": lambda v: v["categories"][0]["cap"].update(name="xor999"),
            "bad table": lambda v: v["categories"][0]["cap"].update(table="wasm"),
            "neutral value": lambda v: v["categories"][3]["cap"].update(value=6144),
            "neutral width": lambda v: v["categories"][3]["cap"].update(width=256),
            "historical random price": lambda v: v["categories"][2]["cap"].update(value=6375),
            "fp value": lambda v: v["categories"][0].update(cap={"table": "floating_point_caps", "name": "f64.add",
                                                                  "width": None, "value": 1}),
            "fp unknown": lambda v: v["categories"][0].update(cap={"table": "floating_point_caps", "name": "f64.exp",
                                                                    "width": None, "value": 1}),
            "hash width": lambda v: v["categories"][0].update(cap={"table": "hash_caps", "name": "sha256-compression",
                                                                    "width": 32, "value": 115276}),
            "citation hash": lambda v: v["categories"][0]["citations"][0].update(text_sha256="0" * 64),
            "citation line": lambda v: v["categories"][0]["citations"][0].update(line=99),
            "no citations": lambda v: v["categories"][0].update(citations=[]),
            "count basis": lambda v: v["categories"][0].update(count_basis="expected"),
            "duplicate id": lambda v: v["categories"][1].update(id="trial_xor"),
            "unknown field": lambda v: v["categories"][0].update(note="x"),
            "accepted anchor": lambda v: v.update(accepted_anchor={"time_log2": "1"}),
            "schema version": lambda v: v.update(schema_version="hashsmash-tightening-ledger-v1"),
            "negative subtract": lambda v: v["categories"][2].update(
                count={"op": "subtract", "args": [fx.literal(1), fx.literal(2)]}),
            "noncanonical literal": lambda v: v["categories"][2].update(count=fx.literal("01")),
            "oversized value": lambda v: v["categories"][2].update(
                count={"op": "ceil_power_of_two", "exponent": "5000"}),
            "missing H citation": lambda v: v.update(target_compressions={"count": fx.literal(1), "citations": []}),
            "unsupported round": lambda v: v.update(target_id="blake3-r8"),
            "orchard": lambda v: v.update(target_id="poseidon-orchard-r3"),
        }
        for name, mutate in cases.items():
            value = deepcopy(fx.ledger())
            mutate(value)
            with self.subTest(case=name), self.assertRaises(VerificationError):
                engine.evaluate(value, fx.lines())

    def test_floating_point_and_hash_caps_price_exactly(self):
        caps = json.loads(engine.CAPS_PATH.read_text())
        value = deepcopy(fx.ledger())
        value["categories"][0]["cap"] = {"table": "floating_point_caps", "name": "f64.div", "width": None,
                                         "value": caps["floating_point_caps"]["f64.div"]}
        value["categories"][1]["cap"] = {"table": "hash_caps", "name": "keccak-f1600-permutation", "width": None,
                                         "value": 153600}
        value = fx.finalize(value)
        result = engine.evaluate(value, fx.lines())
        trials = 1099511627776
        self.assertEqual(int(result["absolute_gate_work_bound"]),
                         trials * 1000 * caps["floating_point_caps"]["f64.div"] + trials * 200 * 153600 + 5000 * 6375)

    def test_value_and_node_budgets(self):
        huge = {"op": "multiply", "args": [{"op": "ceil_power_of_two", "exponent": "4000"}] * 2}
        value = deepcopy(fx.ledger())
        value["categories"][2]["count"] = huge
        with self.assertRaisesRegex(VerificationError, "exceeds"):
            engine.evaluate(value, fx.lines())
        deep = fx.literal(1)
        for _ in range(40):
            deep = {"op": "add", "args": [deep]}
        value["categories"][2]["count"] = deep
        with self.assertRaisesRegex(VerificationError, "depth"):
            engine.evaluate(value, fx.lines())

    def test_unregistered_numerator_requires_zero_target_compressions(self):
        value = fx.finalize(fx.ledger(target="sha256-r20"))
        self.assertIsNone(engine.evaluate(value, fx.lines())["numerator_gate_count"])
        value["target_compressions"] = {"count": fx.literal(1), "citations": fx.cite(6)}
        with self.assertRaisesRegex(VerificationError, "no registered per-round N"):
            engine.evaluate(value, fx.lines())

    def test_bound_below_one_hash_is_rejected(self):
        value = {"schema_version": engine.SCHEMA_VERSION, "target_id": "blake3-r3", "memory_log2_bytes": "0",
                 "categories": [], "target_compressions": {"count": fx.literal(0), "citations": []},
                 "direct_gate_components": [{"id": "tiny", "description": "d", "gate_count": fx.literal(5),
                                             "citations": fx.cite(1)}],
                 "totals": {"absolute_gate_work_bound": "5", "time_log2": "0.000000000000"}}
        with self.assertRaisesRegex(VerificationError, "below one canonical"):
            engine.evaluate(value, fx.lines())

    def test_bytes_entry_point_rejects_oversized_and_invalid_json(self):
        with self.assertRaisesRegex(VerificationError, "exceeds"):
            engine.evaluate_bytes(b" " * (engine.MAX_LEDGER_BYTES + 1), fx.PROOF.encode())
        with self.assertRaises(VerificationError):
            engine.evaluate_bytes(b'{"a":1,"a":2}', fx.PROOF.encode())

    @unittest.skipUnless(EXAMPLE_PROOF.is_file(), "verified BLAKE3 r3 proof text is not available offline")
    def test_worked_example_reproduces_the_verified_bound(self):
        example = json.loads(EXAMPLE.read_text())
        result = engine.evaluate(example, EXAMPLE_PROOF.read_text().splitlines())
        self.assertEqual(result["absolute_gate_work_bound"], EXAMPLE_BOUND["absolute_gate_work_bound"])
        self.assertEqual(result["time_log2"], EXAMPLE_BOUND["time_log2"])
        preprocessing = [row for row in result["rows"] if row["id"].startswith("preprocessing_")]
        self.assertEqual({row["cap"]["value"] for row in preprocessing}, {50099})

    def test_worked_example_shape_without_proof(self):
        example = json.loads(EXAMPLE.read_text())
        self.assertEqual(example["schema_version"], engine.SCHEMA_VERSION)
        self.assertEqual(example["target_id"], "sha3-256-r13")
        self.assertTrue(any(row["cap"]["table"] == "neutral_caps" for row in example["categories"]))


if __name__ == "__main__":
    unittest.main()
