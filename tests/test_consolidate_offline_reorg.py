"""Offline tests for engine v2 relabelling and reorg consolidation helpers."""

import hashlib
import json
from pathlib import Path
import unittest

from scripts import conservative_reorg_engine as v1
from scripts import conservative_reorg_engine_v2 as v2
from scripts import consolidate_offline_reorg as consolidate
from tests.test_frozen_pareto_results import RecordsFixture
from verifier.errors import VerificationError


def literal(value):
    return {"op": "literal", "value": str(value)}


def k_cap(name):
    return {"table": "old_word_ram_primitive_caps", "name": name, "width": None, "value": 6375}


class EngineV2Tests(unittest.TestCase):
    lines = ["accounting line", "remainder line"]

    def citation(self, line=1):
        return [{"line": line, "text_sha256": hashlib.sha256(
            self.lines[line - 1].encode()).hexdigest()}]

    def ledger(self):
        c_value = v1.target_constants("sha256-r39")[0]
        return {
            "schema_version": "hashsmash-tightening-ledger-v1",
            "submission_id": "x",
            "target_id": "sha256-r39",
            "memory_log2_bytes": "20",
            "accepted_anchor": {"time_log2": v1.upward_log2_ratio(30, c_value)},
            "accepted_old_unit_total": literal(30),
            "categories": [
                {"id": "xor", "count": literal(10), "citations": self.citation(),
                 "cap": {"table": "old_word_ram_primitive_caps", "name": "xor256",
                         "width": None, "value": 256}},
                {"id": "random", "count": literal(12), "citations": self.citation(2),
                 "cap": k_cap("independent-uniform-random256")},
                {"id": "shift", "count": literal(8), "citations": self.citation(2),
                 "cap": k_cap("variable-arithmetic-right-shift256")},
            ],
            "target_compressions": {"count": literal(0), "citations": self.citation()},
            "direct_gate_components": [],
        }

    def test_pinned_v1_is_d23bcbe8(self):
        self.assertEqual(v2.pinned_v1_sha256(), v2.PINNED_V1_SHA256)
        self.assertIs(v2.evaluate_ledger.__code__, v1.evaluate_ledger.__code__)

    def test_k_is_the_largest_old_primitive_cap(self):
        self.assertEqual(v2.k_max_old_primitive(), 6375)

    def test_relabelling_changes_no_count_gate_total_or_score(self):
        ledger = self.ledger()
        relabelled, changes = v2.relabel_k_carriers(ledger)
        self.assertEqual([change["from"] for change in changes],
                         ["independent-uniform-random256", "variable-arithmetic-right-shift256"])
        self.assertEqual(ledger["categories"][1]["cap"]["name"], "independent-uniform-random256")
        original = v1.evaluate_ledger(ledger, self.lines, "999")
        self.assertEqual(v2.evaluate_ledger(relabelled, self.lines, "999"), original)
        self.assertEqual(v2.evaluate_ledger(ledger, self.lines, "999"), original)
        self.assertEqual(original["absolute_gate_work_bound"], str(10 * 256 + 20 * 6375))
        with self.assertRaises(KeyError):
            v1.evaluate_ledger(relabelled, self.lines, "999")
        _, _, _, proof = consolidate.evaluate_both(ledger, self.lines, "999")
        self.assertEqual((proof["random_word_rows"], proof["arith_shift_rows"]), (1, 1))
        self.assertEqual(proof["k_priced_gates"], str(20 * 6375))

    def test_neutral_label_is_strict(self):
        caps = json.loads(v1.CAPS_PATH.read_text())
        for change in ({"value": 6374}, {"width": 256}):
            with self.assertRaises(VerificationError):
                v2.resolve_cap({**k_cap(v2.K_NAME), **change}, caps)
        bad = self.ledger()
        bad["categories"][1]["cap"]["value"] = 0
        with self.assertRaises(VerificationError):
            v2.relabel_k_carriers(bad)


class ConsolidationHelperTests(unittest.TestCase):
    def test_anchor_correction_replaces_total_and_remainder_only(self):
        old, new = "100", "105"
        ledger = {
            "accepted_old_unit_total": literal(old),
            "categories": [{"count": {"op": "subtract", "args": [literal(old), literal(40)]}}],
        }
        corrected = consolidate.correct_anchor_total(ledger, {"old_total": old, "new_total": new})
        self.assertEqual(corrected["accepted_old_unit_total"], literal(new))
        self.assertEqual(corrected["categories"][0]["count"]["args"][0], literal(new))
        ledger["categories"] = []
        with self.assertRaises(consolidate.BuildError):
            consolidate.correct_anchor_total(ledger, {"old_total": old, "new_total": new})

    def test_newest_tier_wins_and_same_tier_conflicts_fail(self):
        entries = {"a": [
            {"tier": 1, "verdict_path": Path("r1")},
            {"tier": 3.5, "verdict_path": Path("split")},
            {"tier": 3, "verdict_path": Path("optB")},
        ]}
        selected, _ = consolidate.select_results(entries)
        self.assertEqual(selected["a"]["chosen"]["verdict_path"], Path("split"))
        self.assertEqual(len(selected["a"]["superseded"]), 2)
        with self.assertRaises(consolidate.BuildError):
            consolidate.select_results({"a": [
                {"tier": 3, "verdict_path": Path("x")}, {"tier": 3, "verdict_path": Path("y")},
            ]})

    def test_round_ties_use_one_millibit(self):
        records = [
            {"family": "sha256", "rounds": 40, "submission_id": name, "score": score,
             "method": "tightened", "family_id": "F1"}
            for name, score in (("a", "127.5000"), ("b", "127.5010"), ("c", "127.5020"))
        ] + [
            {"family": "sha256", "rounds": 41, "submission_id": name, "score": score,
             "method": "tightened", "family_id": "F1"}
            for name, score in (("d", "127.5000"), ("e", "127.5011"))
        ]
        summary = consolidate.round_ties(records)["SHA-256"]
        self.assertEqual([row["top_two_tie"] for row in summary], [True, False])
        self.assertEqual([item["submission_id"] for item in summary[0]["leaders"]], ["a", "b"])
        consolidate.pareto_flags(records)
        self.assertEqual([r["submission_id"] for r in records if r["pareto_frontier"]], ["d"])

    def test_schema_subset_validator_matches_frozen_schema(self):
        schema = json.loads(consolidate.FROZEN_SCHEMA_PATH.read_text())
        fixture = RecordsFixture()
        self.addCleanup(fixture.close)
        consolidate.schema_validate(fixture.results, schema, schema)
        bad = json.loads(json.dumps(fixture.results))
        bad["entries"][0]["score"] = [39, 75.25, 1]
        with self.assertRaises(consolidate.BuildError):
            consolidate.schema_validate(bad, schema, schema)
        bad = json.loads(json.dumps(fixture.results))
        bad["entries"][0]["identity"]["candidate_key"] = "digest:xyz"
        with self.assertRaises(consolidate.BuildError):
            consolidate.schema_validate(bad, schema, schema)

    def test_bundles_are_byte_deterministic(self):
        files = {"b.json": b"{}\n", "a/verdict.md": b"text"}
        self.assertEqual(consolidate.deterministic_zip(files),
                         consolidate.deterministic_zip(dict(reversed(files.items()))))

    def test_frozen_identity_maps_inventory_commit(self):
        evidence = {"result_id": "r", "evaluation_id": "e", "policy_version_id": "p",
                    "source_ref": "s", "job_id": "j", "commit": "c"}
        identity = consolidate.frozen_identity({
            "benchmark_id": "b", "submission_id": "x", "candidate_key": "k", "packet_id": "p",
            "score": evidence, "validity": {**evidence, "valid": True}, "version": "v",
        })
        self.assertEqual(identity["score"]["commit_sha"], "c")
        self.assertNotIn("commit", identity["validity"])
        self.assertIs(identity["validity"]["valid"], True)


if __name__ == "__main__":
    unittest.main()
