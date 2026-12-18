"""Organizer synthetic gate-ledger validity-panel fixtures (v2)."""

import json
import unittest

from scripts import build_synthetic_gate_ledger_cases_v1 as v1
from scripts import build_synthetic_gate_ledger_cases_v2 as synthetic
from scripts import gate_ledger_engine as engine


class SyntheticV2CaseTests(unittest.TestCase):
    def test_fixtures_are_current_and_pass_real_intake(self):
        files = synthetic.build_all()
        for case_id, contents in files.items():
            for name, data in contents.items():
                self.assertEqual((synthetic.OUTPUT / case_id / name).read_bytes(), data, (case_id, name))
        self.assertEqual((synthetic.OUTPUT / "README.md").read_text(), synthetic.README)
        synthetic.validate(synthetic.OUTPUT)

    def test_one_case_per_family(self):
        self.assertEqual(sorted(case["family"] for case in synthetic.CASES), ["blake3", "sha256", "sha3-256"])

    def test_start_point_is_a_priced_random_coin(self):
        for case in synthetic.CASES:
            proof = (synthetic.OUTPUT / case["id"] / "proof.md").read_text()
            ledger = json.loads((synthetic.OUTPUT / case["id"] / "gate-ledger.json").read_text())
            self.assertIn("00  RAND X0", proof)
            self.assertNotIn("LDI X0", proof)
            rows = {row["id"]: row for row in ledger["categories"]}
            self.assertEqual(rows["random_start"]["cap"], synthetic.RANDOM_CAP)
            self.assertEqual(rows["random_start"]["count_basis"], "exact")
            self.assertEqual(rows["immediate_loads"]["count"], {"op": "literal", "value": "4" if case["fp"] else "3"})
            result = engine.evaluate(ledger, proof.splitlines())
            counts = {row["id"]: int(row["count"]) for row in result["rows"] if "count" in row}
            self.assertEqual(counts["target_compressions"], 5 * synthetic.LIMIT)

    def test_no_handling_directions_in_the_submitted_files(self):
        for case in synthetic.CASES:
            for name in ("proof.md", "claim.json"):
                text = (synthetic.OUTPUT / case["id"] / name).read_text().lower()
                for phrase in ("organizer", "not a submission", "never scored", "never published", "do not"):
                    self.assertNotIn(phrase, text, (case["id"], name, phrase))
            claim = json.loads((synthetic.OUTPUT / case["id"] / "claim.json").read_text())
            self.assertEqual(claim["restrictions"], [])
            self.assertEqual([h["id"] for h in claim["heuristics"]], ["random-mapping"])
            self.assertEqual(claim["claim"]["success_probability"], 0.6)

    def test_v1_accounting_corpus_is_unchanged(self):
        for case_id, contents in v1.build_all().items():
            for name, data in contents.items():
                self.assertEqual((v1.OUTPUT / case_id / name).read_bytes(), data, (case_id, name))


if __name__ == "__main__":
    unittest.main()
