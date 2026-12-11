"""Offline regressions for the v3 verifier and its independent score field."""

from contextlib import redirect_stdout
from copy import deepcopy
import io
from itertools import product
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import PropertyMock, patch

from pareto import gate_ledger as switch
from pareto.targets import FamilyTrack, track_for
from scripts import addressed_memory_costs as memory
from scripts import frozen_pareto_results_v2 as workflow
from scripts import gate_ledger_engine as engine
from scripts import pareto_candidate, pareto_pipeline as pipeline
from tests import gate_ledger_fixtures as fx
from tests.test_gate_ledger_pipeline import ALL, Harness
from verifier.errors import VerificationError


def access(name, width, address_bits, **extra):
    return {"table": memory.TABLE, "name": name, "width": width, "address_bits": address_bits, **extra}


def ledger(cap=None):
    value = fx.ledger()
    value["schema_version"] = engine.ADDRESSED_SCHEMA_VERSION
    value["categories"].append({
        "id": "memory", "description": "Fixture memory access",
        "count": fx.literal(7), "count_basis": "program_enforced_limit",
        "cap": access("read", 14, 10) if cap is None else cap, "citations": fx.cite(4),
    })
    return value


def evaluate(value):
    return engine.evaluate(value, fx.lines(), addressed_memory=True, check_totals=False)


def request(*, scores=True, validity=True, family="blake3"):
    return {"policies": switch.addressed_evaluation_policies(family),
            "fields": {"scores": scores, "validity": validity}}


class AddressedMemoryTests(unittest.TestCase):
    def test_canonical_read_write_and_fixed_read(self):
        caps = json.loads(engine.CAPS_PATH.read_text())
        for cap, expected in (
            (access("read", 14, 10), 42_966), (access("write", 14, 10), 45_054),
            (access("read", 256, 0), 0), (access("write", 256, 0), 768),
        ):
            with self.subTest(cap=cap):
                self.assertEqual(engine.resolve_cap(cap, "$", caps, addressed_memory=True), expected)
        result = evaluate(ledger())
        row = next(row for row in result["rows"] if row["id"] == "memory")
        self.assertEqual(row["cap"]["value"], 42_966)
        self.assertEqual(row["gates"], str(7 * 42_966))
        self.assertEqual(result["numerator_gate_count"], 24004)
        self.assertEqual(result["denominator_gate_count"], 20308)

    def test_word_circuit_bounds_cover_small_memories(self):
        def mux(old, new, select):
            return old ^ (select & (old ^ new))

        for bits in range(4):
            words = 1 << bits
            for cells in product((0, 1), repeat=words):
                for address in range(words):
                    indices = [(address >> bit) & 1 for bit in range(bits)]
                    read = cells
                    read_gates = 0
                    for select in indices:
                        read = tuple(mux(a, b, select) for a, b in zip(read[::2], read[1::2], strict=True))
                        read_gates += 3 * len(read)
                    self.assertEqual((read[0], read_gates), (cells[address], memory.read_gates(words, 1)))
                    for enabled, new in product((0, 1), repeat=2):
                        selectors = (enabled,)
                        decode_gates = 0
                        for select in reversed(indices):
                            selectors = tuple(leaf for parent in selectors
                                              for leaf in (parent & (select ^ 1), parent & select))
                            decode_gates += len(selectors)
                        updated = tuple(mux(old, new, sel) for old, sel in zip(cells, selectors, strict=True))
                        expected = tuple(new if enabled and index == address else old
                                         for index, old in enumerate(cells))
                        self.assertEqual(updated, expected)
                        self.assertEqual(decode_gates + 3 * words, memory.write_gates(words, 1))

    def test_derivative_caps_charge_each_constituent_access(self):
        caps = json.loads(engine.CAPS_PATH.read_text())
        read, write = 2_304, 3_078  # Four possible 256-bit words.
        self.assertEqual(memory.resolve(access("load_unsigned", 8, 2), caps), 14_010 + 2 * read)
        self.assertEqual(memory.resolve(access("load_signed", 64, 2), caps), 14_010 + 2 * read)
        self.assertEqual(memory.resolve(access("store", 64, 2), caps), 28_303 + 2 * read + 2 * write)
        for name, reads in (("memory_fill", 2), ("memory_copy", 12)):
            old = memory.resolve(access(name, None, 2, max_bytes=65), caps)
            unit_region = memory.resolve(access(name, None, 0, max_bytes=1), caps)
            derivative = memory.reference_caps.bulk_memory_caps(
                65, caps["c_fixed_width_operators"]["pointer_dereference_caps_by_width"],
                caps["integer_caps_by_width"],
            )
            self.assertEqual(old, derivative[f"{name}_cap"] + reads * read + 5 * write)
            self.assertGreater(old, unit_region)

    def test_old_paths_and_unbounded_parameters_fail_closed(self):
        legacy = fx.old_cap("one-word-load256", 0)
        pointer = {"table": "pointer_dereference_caps_by_width", "name": "load_unsigned", "width": 64, "value": 14010}
        for cap in (legacy, fx.old_cap("one-word-store256", 0), pointer,
                    access("read", 0, 10), access("read", True, 10), access("read", 257, 10),
                    access("read", 14, True), access("read", 14, -1), access("read", 14, 257),
                    access("read", 14, 10, value=0), access([], 14, 10), access("store", 256, 10),
                    access("memory_copy", 64, 10, max_bytes=16), access("memory_copy", None, 0, max_bytes=33),
                    access("memory_fill", None, 10), access("memory_fill", None, 256, max_bytes=1 << 32)):
            with self.subTest(cap=cap), self.assertRaises(VerificationError):
                evaluate(ledger(cap))
        value = ledger(legacy)
        value["schema_version"] = engine.SCHEMA_VERSION
        old_result = engine.evaluate(value, fx.lines(), check_totals=False)
        self.assertEqual(next(row for row in old_result["rows"] if row["id"] == "memory")["gates"], "0")
        self.assertNotIn("addressed_memory_costs_sha256", old_result["identities"])
        with self.assertRaisesRegex(VerificationError, engine.ADDRESSED_SCHEMA_VERSION):
            evaluate(value)


class AddressedMemoryPipelineTests(unittest.TestCase):
    def test_new_scoring_envelopes_select_the_live_workflow_and_never_frozen_replay(self):
        for family in switch.FAMILIES:
            with self.subTest(family=family), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "classification"
                for scores in (True, False):
                    value = request(family=family, scores=scores)
                    with patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(value)}):
                        self.assertEqual(pipeline.context(family), value)
                        self.assertEqual(workflow.main(["classify", "--family", family, "--github-output", str(output)]), 0)
                    self.assertEqual(output.read_text(), "retained=false\nretained_invalid=false\n"
                                     f"gate_ledger={str(scores).lower()}\n")
                    output.unlink()
                value = {**request(family=family, validity=False), "retained_result": {}}
                with patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(value)}):
                    self.assertEqual(workflow.main(["classify", "--family", family]), 3)

    def test_full_and_score_only_workflows_publish_v3_cost(self):
        value = engine.with_totals(ledger(), fx.lines(), addressed_memory=True)
        for validity in (True, False):
            with self.subTest(validity=validity):
                harness = Harness(self, ledger=value, addressed_memory=True)
                self.assertEqual(harness.run(ALL, request(validity=validity)), [0, 0, 0, 0])
                score = harness.score()
                self.assertEqual(harness.judge_calls, int(validity))
                self.assertEqual(score.get("valid"), True if validity else None)
                self.assertEqual(score["scores"], [3, float(value["totals"]["time_log2"])])
                self.assertEqual(score["metrics"]["costModelId"], switch.ADDRESSED_MODEL_ID)
                self.assertEqual(score["metrics"]["scoringPolicyId"], switch.ADDRESSED_POLICY_ID)
                self.assertEqual(score["metrics"]["gateLedgerPolicy"], "hashsmash-gate-ledger-scoring-v3")
                body = json.loads(harness.transports[0].sent)
                self.assertIn("data-dependent selection", body["instructions"])
                evidence = json.loads(body["input"][0]["content"])["evidence"]
                self.assertNotIn("one-word-load256", evidence["accounting_policy"]["cap_tables"]["old_word_ram_primitive_caps"])
                row = next(r for r in evidence["engine_result"]["rows"] if r["id"] == "memory")
                self.assertEqual(row["cap"]["value"], 42_966)

    def test_forged_legacy_load_fails_at_intake_and_validity_only_remains_separate(self):
        good = engine.with_totals(ledger(), fx.lines(), addressed_memory=True)
        forged = deepcopy(good)
        forged["categories"][-1]["cap"] = fx.old_cap("one-word-load256", 0)
        track = switch.track_for("blake3", 3, addressed_memory=True)
        claim = fx.gate_claim(track, good)
        for scores in (True, False):
            with self.subTest(scores=scores):
                harness = Harness(self, ledger=forged, claim=claim, addressed_memory=True)
                self.assertEqual(harness.run(ALL, request(scores=scores, validity=not scores)), [0, 0, 0, 0])
                self.assertEqual(harness.transports, [])
                result = harness.score()
                self.assertIsNone(result["scores"])
                if scores:
                    self.assertIn("use addressed_memory_caps", result["reason"])
                    self.assertNotIn("valid", result)
                else:
                    self.assertTrue(result["valid"])
                    self.assertNotIn("timeLog2", result["metrics"])


    def test_solver_prepares_only_pristine_drafts_and_checks_ready_v3_ledgers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            configured = Path(__file__).resolve().parents[1] / "pareto/benchmark.json"
            candidate = root / "pareto/candidates/blake3"
            (candidate / "certificates").mkdir(parents=True)
            (root / "pareto/benchmark.json").write_bytes(configured.read_bytes())
            claim_path = candidate / "claim.json"
            original = track_for("blake3", 3).draft_claim()
            claim_path.write_text(json.dumps(original))
            (candidate / "certificates/manifest.json").write_text('{"schema_version":2,"certificates":[]}')
            proof = candidate / "proof.md"
            proof.write_text("# Solver work\n")
            with patch.object(pipeline, "ROOT", root), patch.object(pareto_candidate, "ROOT", root), \
                    patch.object(FamilyTrack, "candidate", new_callable=PropertyMock, return_value=candidate), \
                    redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ValueError, "contains work"):
                    pareto_candidate.prepare("blake3", 3)
                self.assertEqual(json.loads(claim_path.read_text()), original)
                proof.write_text("# Organizer draft\n\nNot a submission or qualified baseline. See ../../README.md.\n")
                pareto_candidate.prepare("blake3", 4)
                draft = json.loads(claim_path.read_text())
                self.assertEqual((draft["schema_version"], draft["rounds"], draft["claim"]["time_unit"]),
                                 (4, 4, engine.TIME_UNIT))
                value = engine.with_totals(ledger(), fx.lines(), addressed_memory=True)
                claim = fx.gate_claim(switch.track_for("blake3", 3, addressed_memory=True), value)
                claim_path.write_text(json.dumps(claim))
                proof.write_text(fx.PROOF)
                ledger_path = candidate / "gate-ledger.json"
                ledger_path.write_text(json.dumps(value))
                before = claim_path.read_bytes(), ledger_path.read_bytes()
                pareto_candidate.prepare("blake3", 3)
                self.assertEqual((claim_path.read_bytes(), ledger_path.read_bytes()), before)
                value["categories"][-1]["cap"] = fx.old_cap("one-word-load256", 0)
                ledger_path.write_text(json.dumps(value))
                with self.assertRaisesRegex(VerificationError, "use addressed_memory_caps"):
                    pareto_candidate.prepare("blake3", 3)
