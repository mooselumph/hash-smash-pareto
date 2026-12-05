"""Coverage for the per-round constants N and D that gate ledgers price against.

The score-only capsule tests at source commit 7700509f are omitted with that machinery.
"""

import json
import math
from pathlib import Path
import unittest

from scripts import reference_historical_target_gate_costs_v2 as reference


ROOT = Path(__file__).resolve().parents[1]


class HistoricalTargetConversionsV2Tests(unittest.TestCase):
    def test_all_constants_reproduce_and_registries_match(self):
        rows = reference.verify_all()
        self.assertEqual(len(rows), 45)
        self.assertEqual(rows["sha256-r40"]["source_reference_operation_cost"], 2896)
        self.assertEqual(rows["sha256-r64"]["numerator_gate_count"], 115276)
        self.assertEqual(rows["sha3-256-r7"]["source_reference_operation_cost"], 1897)
        self.assertEqual(rows["sha3-256-r24"]["numerator_gate_count"], 153600)
        self.assertEqual(rows["blake3-r3"]["source_reference_operation_cost"], 638)

    def test_sha3_arbitrary_state_permutation_costs_6400_gates_per_round(self):
        for rounds in range(7, 25):
            with self.subTest(rounds=rounds):
                circuit, outputs = reference.sha3_arbitrary_permutation_circuit(rounds)
                self.assertEqual(circuit.input_count, 1600)
                self.assertEqual(circuit.live_gate_count(outputs), 6400 * rounds)
                self.assertEqual(reference.sha3_source_operation_cost(rounds), 271 * rounds)

    def test_production_revision_mapping_is_identical(self):
        normalizers = json.loads(reference.SOURCE_NORMALIZERS_PATH.read_text())
        revisions = normalizers["production_evaluator_revisions"]
        self.assertEqual(
            {row["commit"]: row["tree"] for row in revisions},
            reference.PRODUCTION_REVISIONS,
        )
        rows = reference.target_rows()
        for target, row in rows.items():
            with self.subTest(target=target):
                additive = math.log2(max(
                    row["numerator_gate_count"],
                    6375 * row["source_reference_operation_cost"],
                ) / row["normalization_denominator_gate_count"])
                self.assertTrue(math.isfinite(additive))


if __name__ == "__main__":
    unittest.main()
