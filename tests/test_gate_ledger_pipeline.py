"""Offline Pareto pipeline tests for the gate-ledger switch; fake judges, no participant code."""

from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from pareto.gate_ledger import track_for as gate_track_for
from unittest.mock import patch

from pareto import gate_ledger as switch
from pareto.scoring import evaluation_policies
from pareto.targets import track_for
from scripts import frozen_pareto_results_v2 as frozen_v2
from scripts import pareto_gate_ledger as live
from scripts import pareto_pipeline as pipeline
from scripts.hashsmash_pipeline import RunPaths
from tests import gate_ledger_fixtures as fx
from tests import manifest_forms
from tests.test_gate_ledger_review import Transport
from judge import gate_ledger_review as review
from verifier.io import sha256_bytes

ROOT = Path(__file__).resolve().parents[1]


def evaluation(*, active=True, fields=None, family="blake3"):
    return {"policies": switch.active_evaluation_policies(family) if active else evaluation_policies(family),
            "fields": fields or {"scores": True, "validity": True},
            "admission": {"acceptedRoundCounts": [3]}}


class Harness:
    """A temporary Pareto state root with a ready gate-ledger candidate."""

    def __init__(self, test, *, ledger=None, claim=None, review_verdict="accept", gated=True,
                 extra_ledger=False, addressed_memory=False):
        tmp = tempfile.TemporaryDirectory()
        test.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.track = (gate_track_for("blake3", 3, addressed_memory=addressed_memory)
                      if gated else track_for("blake3", 3))
        self.ledger = fx.ledger() if ledger is None else ledger
        if gated:
            self.candidate = fx.gate_candidate(self.root, self.track, self.ledger, claim=claim)
        else:
            from tests.helpers import candidate_fixture
            self.candidate = candidate_fixture(self.root, self.track)
            if extra_ledger:
                (self.candidate / "gate-ledger.json").write_text(json.dumps(self.ledger))
        self.paths = RunPaths.for_track(self.track, state_root=self.root / "pareto/.yukon", candidate=self.candidate)
        self.review_verdict = review_verdict
        self.transports = []

    def fake_accounting(self, paths):
        transport = Transport(fx.sol_payload(fx.review_for(self.ledger, self.review_verdict)))
        self.transports.append(transport)
        client = review.GateLedgerBedrockClient(review.pinned_config("fixture-key"), transport=transport)
        return self.real_accounting(paths, client=client)

    real_accounting = staticmethod(live.run_accounting)

    def fake_score(self, paths):
        # Stand-in for the unchanged paired validity scorer: claim time, original metric labels.
        claim = json.loads((self.candidate / "claim.json").read_text())["claim"]
        paths.score.parent.mkdir(parents=True, exist_ok=True)
        paths.score.write_text(json.dumps({"score": claim["time_log2"], "metrics": {
            "timeLog2": claim["time_log2"], "memoryLog2Bytes": claim["memory_log2_bytes"],
            "costModelId": "collision-gates-v2", "timeUnit": "target-compressions", "reviewStatus": "plausible_not_refuted"}}))
        return 0

    def run(self, phases, request):
        environment = {"YUKON_EVALUATION": json.dumps(request)}
        with patch.object(pipeline, "ROOT", self.root), \
                patch.object(pipeline, "select_track", return_value=self.track), \
                patch.object(pipeline.original.RunPaths, "for_track", return_value=self.paths), \
                patch.object(pipeline.original, "run_judge", return_value=0) as judge, \
                patch.object(pipeline.original, "run_score", side_effect=self.fake_score), \
                patch.object(pipeline.gate_ledger, "run_accounting", side_effect=self.fake_accounting), \
                patch.dict(os.environ, environment):
            codes = [pipeline.run(phase, "blake3") for phase in phases]
        self.judge_calls = judge.call_count
        return codes

    def outcome(self):
        return json.loads((self.root / "pareto/.yukon/work/tracks/blake3-pareto/pareto-outcome.json").read_text())

    def score(self):
        return json.loads((self.root / "pareto/.yukon/scores/blake3.json").read_text())


ALL = ("intake", "judge", "accounting", "score")


class SwitchTests(unittest.TestCase):
    def test_switch_is_inactive_versioned_and_pinned(self):
        policy = switch.switch_policy()
        self.assertEqual(policy["activation"], "inactive")
        self.assertEqual(policy["supersedes"], "hashsmash-gate-cap-v8-retained-v1")
        switch.verify_pins()
        for track in manifest_forms.inactive_manifest()["tracks"]:
            self.assertNotIn("reorg_policy", track["paretoPolicies"]["scoring"])
        self.assertFalse(switch.is_active("blake3", evaluation(active=False)))
        self.assertTrue(switch.is_active("blake3", evaluation()))
        self.assertFalse(switch.is_active("poseidon", evaluation()))
        from scripts import pin_gate_ledger_switch
        self.assertEqual(switch.POLICY_PATH.read_text(), pin_gate_ledger_switch.render())

    def test_context_accepts_base_and_switch_envelopes_only(self):
        for request in (evaluation(), evaluation(active=False)):
            with patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(request)}):
                self.assertEqual(pipeline.context("blake3"), request)
        stale = evaluation()
        stale["policies"]["scoring"]["reorg_policy"] = "hashsmash-gate-cap-v8-retained-v1"
        with patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(stale)}), \
                self.assertRaisesRegex(ValueError, "does not support"):
            pipeline.context("blake3")

    def test_gate_track_changes_configuration_identity(self):
        self.assertNotEqual(track_for("sha256", 39).config_sha256(),
                            gate_track_for("sha256", 39).config_sha256())
        self.assertIn("gate_ledger_policy", gate_track_for("sha256", 39).benchmark())
        with self.assertRaises(Exception):
            gate_track_for("poseidon", 3)


class ClaimVersionTests(unittest.TestCase):
    def test_claim_versions_are_track_specific(self):
        from verifier.errors import VerificationError
        from verifier.schema_validation import validate_claim
        gated, plain = gate_track_for("blake3", 3), track_for("blake3", 3)
        claim = fx.gate_claim(gated, fx.ledger())
        validate_claim(deepcopy(claim), track=gated)
        with self.assertRaises(VerificationError):
            validate_claim(deepcopy(claim), track=plain)
        old = plain.draft_claim()
        validate_claim(deepcopy(old), track=plain)
        with self.assertRaises(VerificationError):
            validate_claim(deepcopy(old), track=gated)
        draft = deepcopy(claim)
        draft.update(submission_state="draft")
        draft.pop("gate_ledger")
        validate_claim(draft, track=gated)
        for key, wrong in (("gate_ledger", "ledger.json"),):
            bad = deepcopy(claim)
            bad[key] = wrong
            with self.assertRaises(VerificationError):
                validate_claim(bad, track=gated)


class LivePathTests(unittest.TestCase):
    def test_accepted_ledger_publishes_the_engine_score_unchanged(self):
        harness = Harness(self)
        before = (harness.candidate / "gate-ledger.json").read_bytes()
        self.assertEqual(harness.run(ALL, evaluation()), [0, 0, 0, 0])
        score = harness.score()
        result = json.loads((harness.paths.work / live.EVALUATION_FILE).read_text())
        self.assertTrue(score["valid"])
        self.assertEqual(score["scores"], [3, float(result["time_log2"])])
        self.assertEqual(score["metrics"]["gateLedgerTimeLog2"], result["time_log2"])
        self.assertEqual(score["metrics"]["timeUnit"], "canonical-complete-hash-equivalents")
        self.assertEqual(score["metrics"]["costModelId"], "collision-gates-v2")
        self.assertEqual((harness.candidate / "gate-ledger.json").read_bytes(), before)
        self.assertEqual(harness.judge_calls, 1)
        self.assertEqual(len(harness.transports), 1)

    def test_accounting_reject_is_invalid_with_findings_and_never_rewrites(self):
        harness = Harness(self, review_verdict="reject")
        before = (harness.candidate / "gate-ledger.json").read_bytes()
        harness.run(ALL, evaluation())
        score = harness.score()
        self.assertIs(score["valid"], False)
        self.assertIsNone(score["scores"])
        self.assertIn("Gate-ledger accounting rejected", score["reason"])
        self.assertIn("[trial_branches]", score["reason"])
        self.assertEqual((harness.candidate / "gate-ledger.json").read_bytes(), before)

    def test_engine_failures_reject_at_intake_before_any_judge(self):
        broken = deepcopy(fx.ledger())
        broken["categories"][0]["citations"][0]["text_sha256"] = "0" * 64
        harness = Harness(self, ledger=broken, claim=fx.gate_claim(gate_track_for("blake3", 3), fx.ledger()))
        harness.run(ALL, evaluation())
        self.assertIn("Gate ledger rejected at intake", harness.outcome()["reason"])
        self.assertIn("hash mismatch", harness.outcome()["reason"])
        self.assertEqual(harness.judge_calls, 0)
        self.assertEqual(harness.transports, [])
        claim = fx.gate_claim(gate_track_for("blake3", 3), fx.ledger())
        claim["claim"]["time_log2"] -= 0.5
        harness = Harness(self, claim=claim)
        harness.run(("intake",), evaluation())
        self.assertIn("claim.time_log2 must equal", harness.outcome()["reason"])

    def test_ready_claim_without_ledger_is_rejected(self):
        claim = fx.gate_claim(gate_track_for("blake3", 3), fx.ledger())
        claim.pop("gate_ledger")
        harness = Harness(self, claim=claim)
        harness.run(("intake",), evaluation())
        self.assertIs(harness.outcome()["valid"], False)
        self.assertIn("gate_ledger", harness.outcome()["reason"])

    def test_inactive_path_is_unchanged_and_refuses_a_gate_ledger_file(self):
        harness = Harness(self, gated=False, extra_ledger=True)
        harness.run(("intake",), evaluation(active=False))
        self.assertIn("unexpected file", harness.outcome()["reason"])
        harness = Harness(self, gated=False)
        harness.run(("intake", "judge", "accounting"), evaluation(active=False))
        self.assertEqual(harness.outcome(), {"intake": "passed"})
        self.assertEqual(harness.transports, [])

    def test_score_only_descriptorless_job_skips_validity_and_reports_reject_unscored(self):
        fields = {"scores": True, "validity": False}
        harness = Harness(self, review_verdict="reject")
        harness.run(ALL, evaluation(fields=fields))
        score = harness.score()
        self.assertEqual(harness.judge_calls, 0)
        self.assertNotIn("valid", score)
        self.assertIsNone(score["scores"])
        self.assertIn("Gate-ledger accounting rejected", score["reason"])
        harness = Harness(self)
        harness.run(ALL, evaluation(fields=fields))
        self.assertEqual(harness.score()["scores"][0], 3)

    def test_validity_only_job_is_valid_unscored(self):
        harness = Harness(self)
        harness.run(ALL, evaluation(fields={"scores": False, "validity": True}))
        score = harness.score()
        self.assertTrue(score["valid"])
        self.assertIsNone(score["scores"])

    def test_accounting_infrastructure_failure_fails_closed(self):
        harness = Harness(self)
        harness.run(("intake", "judge"), evaluation())
        with patch.object(pipeline, "ROOT", harness.root), \
                patch.object(pipeline, "select_track", return_value=harness.track), \
                patch.object(pipeline.original.RunPaths, "for_track", return_value=harness.paths), \
                patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(evaluation())}, clear=False):
            for name in ("HASHSMASH_JUDGE_PROVIDER", "AWS_BEARER_TOKEN_BEDROCK", "OPENAI_API_KEY"):
                os.environ.pop(name, None)
            self.assertEqual(pipeline.run("accounting", "blake3"), 3)
        self.assertFalse((harness.paths.work / live.ACCOUNTING_FILE).exists())

    def test_stale_or_unbound_accounting_dossier_cannot_score(self):
        harness = Harness(self)
        harness.run(("intake", "judge", "accounting"), evaluation())
        dossier_path = harness.paths.work / live.ACCOUNTING_FILE
        dossier = json.loads(dossier_path.read_text())
        dossier["binding"]["ledger_sha256"] = "f" * 64
        dossier_path.write_text(json.dumps(dossier))
        with self.assertRaisesRegex(Exception, "does not bind"):
            harness.run(("score",), evaluation())


class RoutingTests(unittest.TestCase):
    def descriptor_request(self):
        from tests.test_frozen_pareto_results import descriptor
        return {"policies": switch.active_evaluation_policies("sha256"),
                "fields": {"scores": True, "validity": False}, "retained_result": descriptor()}

    def test_descriptor_bearing_job_uses_frozen_lookup_only(self):
        request = self.descriptor_request()
        with patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(request), "HASHSMASH_RECORDS_READ_TOKEN": "t"}), \
                patch.object(sys, "argv", ["pareto_pipeline.py", "all", "--family", "sha256"]), \
                patch.object(pipeline, "execute_lookup") as lookup, \
                patch.object(pipeline, "run", side_effect=AssertionError("live phase")):
            self.assertEqual(pipeline.main(), 0)
        lookup.assert_called_once()
        self.assertTrue(frozen_v2.classify_evaluation(json.dumps(request), family="sha256"))

    def test_descriptor_with_base_envelope_is_refused(self):
        request = self.descriptor_request()
        request["policies"] = evaluation_policies("sha256")
        with self.assertRaises(frozen_v2.FrozenResultError):
            frozen_v2.classify_evaluation(json.dumps(request), family="sha256")
        self.assertFalse(frozen_v2.classify_evaluation(json.dumps(evaluation(family="sha256")), family="sha256"))

    def test_frozen_binding_names_the_offline_basis_and_engine_v2(self):
        frozen = switch.switch_policy()["frozen_result_scoring"]
        self.assertEqual(frozen["scoring_policy"], {
            "id": "hashsmash-offline-ledger-basis-v1",
            "sha256": "b47cd54902fbec00940f9814af6bd31a980a60862d797f1bcdbacb517ddd82ef"})
        self.assertEqual(frozen["prompt"], {
            "id": "hashsmash-conservative-reorg-engine-v2",
            "sha256": "fc750fae13590ebc84b748dfef01ea1b04a6f1a9ed3a0837e52cda657a46414d"})
        for path, pinned in (("pareto/frozen-results/offline-ledger-basis-v1.json", frozen["scoring_policy"]),
                             ("scripts/conservative_reorg_engine_v2.py", frozen["prompt"])):
            self.assertEqual(sha256_bytes((ROOT / path).read_bytes()), pinned["sha256"])

    def test_workflow_routes_and_confines_credentials(self):
        workflow = (ROOT / ".github/workflows/pareto-review.yml").read_text()
        self.assertIn("scripts/frozen_pareto_results_v2.py classify", workflow)
        self.assertIn("scripts/frozen_pareto_results_v2.py lookup", workflow)
        accounting = workflow.split("  accounting:\n", 1)[1].split("  score:\n", 1)[0]
        self.assertIn("pareto_pipeline.py accounting", accounting)
        self.assertIn("AWS_BEARER_TOKEN_BEDROCK", accounting)
        self.assertNotIn("HASHSMASH_RECORDS_READ_TOKEN", accounting)
        self.assertIn("needs: [classify, judge, accounting]", workflow.split("  score:\n", 1)[1])
        self.assertIn("if: needs.classify.outputs.gate_ledger == 'true'", accounting)


if __name__ == "__main__":
    unittest.main()
