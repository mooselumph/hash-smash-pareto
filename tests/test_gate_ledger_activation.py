"""Offline checks of the committed activated manifest and the gate-tm-v2 path it enables."""

from copy import deepcopy
from dataclasses import fields
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import unittest
from unittest.mock import patch

from pareto import gate_ledger as switch
from pareto.scoring import evaluation_policies
from pareto.targets import FAMILIES, track_for
from scripts import activate_gate_ledger_switch as activation
from scripts import gate_ledger_engine as engine
from scripts import pareto_pipeline as pipeline
from scripts import pin_gate_ledger_switch as pins
from scripts.reference_gate_costs import (
    LEGACY_CONVERSION_ID, NUMERATOR_WORKLOAD_ID,
    _blake3_circuit, _sha256_circuit, _sha3_256_circuit,
    collision_gates_v2_model, numerator_workload_costs, reference_costs,
)
from verifier.blake3 import blake3
from verifier.errors import VerificationError
from verifier.hash_functions import digest
from verifier.intake import validate_candidate
from verifier.io import canonical_json_bytes, sha256_bytes
from verifier.keccak import sha3_256

from tests import manifest_forms

ROOT = Path(__file__).resolve().parents[1]
SYNTHETIC = ROOT / "tests/fixtures/synthetic-gate-ledger-v1"
BASIS_SHA256 = "b47cd54902fbec00940f9814af6bd31a980a60862d797f1bcdbacb517ddd82ef"
ENGINE_V2_SHA256 = "fc750fae13590ebc84b748dfef01ea1b04a6f1a9ed3a0837e52cda657a46414d"
FROZEN_RESULTS_SHA256 = {
    "sha256": "6b5dd27265f74d6b061195150394b6c6454fdc74bb9c37679e320b7437fb4445",
    "sha3-256": "43403beaa1c536898da5ac7247167a33f0dfc97e4c45b3814a0a4f8ad2fa2bf3",
    "blake3": "0f08a26c8e37841db062b3dc8f28ffb3b77dcdf31a9d24b5863f4dbff4e7b733",
}
TRACK_KEYS = {
    "description", "category", "direction", "mode", "objectives", "paretoPolicies",
    "submissionAdmission", "promotionMode", "editablePaths", "optionalEditablePaths",
    "setupCommand", "benchmarkCommand", "scorePath", "networkPolicy", "runner", "largeFiles",
    "minScoreImprovementBips", "maxSubmissionBytes", "hardware", "name", "exactScores",
}
REQUIRED_TRACK_KEYS = {"description", "category", "editablePaths", "setupCommand",
                       "benchmarkCommand", "scorePath", "name"}
GITHUB_RUNNER_KEYS = {"provider", "workflow", "maxConcurrentWorkflows", "artifactArchive",
                      "baselineRecovery", "scoreArtifactName"}


def load(path):
    return json.loads((ROOT / path).read_text())


def yukon_manifest_issues(manifest):
    """Mirror of Yukon's strict schema-v2 rules (src/benchmark/manifest.ts at 4cbf67210)."""
    issues = []

    def selector_list(values, where):
        if not isinstance(values, list) or not 1 <= len(values) <= 64 or len(set(values)) != len(values):
            issues.append(f"{where}: 1-64 unique selectors")
            return 0
        for value in values:
            if (not isinstance(value, str) or not 1 <= len(value) <= 255 or value != value.strip()
                    or re.search(r"[\x00-\x1f\x7f-\x9f]", value)):
                issues.append(f"{where}: invalid selector {value!r}")
        return len(values)

    if set(manifest) != {"schemaVersion", "name", "tracks"} or manifest["schemaVersion"] != 2:
        issues.append("manifest: schema v2 requires exactly schemaVersion, name and tracks")
    tracks = manifest.get("tracks")
    if not isinstance(tracks, list) or not 1 <= len(tracks) <= 20:
        return issues + ["tracks: 1-20 tracks"]
    for track in tracks:
        where = f"tracks[{track.get('name')}]"
        if set(track) - TRACK_KEYS or REQUIRED_TRACK_KEYS - set(track):
            issues.append(f"{where}: unknown or missing keys")
        name = track.get("name")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 63 or "/" in name:
            issues.append(f"{where}: invalid name")
        if track.get("mode") not in (None, "scalar", "pareto"):
            issues.append(f"{where}: invalid mode")
        policies = track.get("paretoPolicies")
        if policies is not None and (not isinstance(policies, dict) or set(policies) != {"scoring", "validity"}):
            issues.append(f"{where}: paretoPolicies requires exactly scoring and validity")
        for key in ("objectives",):
            for objective in track.get(key, []):
                if set(objective) != {"name", "direction"} or objective["direction"] not in {"+", "-"}:
                    issues.append(f"{where}: invalid objective")
        for key in ("editablePaths", "setupCommand", "benchmarkCommand"):
            value = track.get(key)
            if not isinstance(value, list) or not value or not all(isinstance(item, str) and item.strip() for item in value):
                issues.append(f"{where}.{key}: nonempty string list")
        runner = track.get("runner")
        if runner is not None:
            if runner.get("provider") != "github-actions" or set(runner) - GITHUB_RUNNER_KEYS:
                issues.append(f"{where}.runner: strict github-actions runner")
            if not re.fullmatch(r"[A-Za-z0-9._-]+\.(yml|yaml)", str(runner.get("workflow", ""))):
                issues.append(f"{where}.runner.workflow: invalid")
            cap = runner.get("maxConcurrentWorkflows")
            if cap is not None and (type(cap) is not int or cap < 1):
                issues.append(f"{where}.runner.maxConcurrentWorkflows: positive integer")
            archive = runner.get("artifactArchive")
            if archive is not None:
                if not isinstance(archive, dict) or not archive or set(archive) - {"names", "prefixes"}:
                    issues.append(f"{where}.runner.artifactArchive: strict names/prefixes")
                else:
                    count = sum(selector_list(archive[key], f"{where}.runner.artifactArchive.{key}")
                                for key in archive)
                    if not 1 <= count <= 64:
                        issues.append(f"{where}.runner.artifactArchive: 1-64 selectors")
    return issues


class ActivatedManifestTests(unittest.TestCase):
    def setUp(self):
        self.inactive = manifest_forms.inactive_manifest()
        self.active = load("pareto/activation/benchmark.json")

    def test_committed_artifacts_are_current(self):
        self.assertEqual(activation.main(["--check"]), 0)
        self.assertEqual(pins.OUTPUT.read_text(), pins.render())

    def test_both_forms_satisfy_the_yukon_manifest_schema(self):
        self.assertEqual(yukon_manifest_issues(self.inactive), [])
        self.assertEqual(yukon_manifest_issues(self.active), [])
        broken = deepcopy(self.active)
        broken["tracks"][0]["runner"]["artifactArchive"] = {"names": []}
        self.assertTrue(yukon_manifest_issues(broken))
        broken = deepcopy(self.active)
        broken["tracks"][0]["runner"]["maxConcurrentWorkflows"] = 0
        self.assertTrue(yukon_manifest_issues(broken))

    def test_forms_differ_only_in_the_intended_keys(self):
        inactive, active = deepcopy(self.inactive), deepcopy(self.active)
        changed = []
        for before, after in zip(inactive["tracks"], active["tracks"], strict=True):
            if before["name"] in switch.FAMILIES:
                self.assertEqual(before["paretoPolicies"]["scoring"], evaluation_policies(before["name"])["scoring"])
                self.assertEqual(after["paretoPolicies"]["scoring"],
                                 switch.active_evaluation_policies(after["name"])["scoring"])
                self.assertNotIn("artifactArchive", before["runner"])
                self.assertEqual(after["runner"]["artifactArchive"], {"names": ["reorg-judgment-record"]})
                self.assertNotIn("maxConcurrentWorkflows", before["runner"])
                self.assertEqual(after["runner"]["maxConcurrentWorkflows"], activation.MAX_CONCURRENT_WORKFLOWS)
                for value in (before, after):
                    value["paretoPolicies"].pop("scoring")
                    value["runner"].pop("artifactArchive", None)
                    value["runner"].pop("maxConcurrentWorkflows", None)
                changed.append(before["name"])
        self.assertEqual(changed, list(switch.FAMILIES))
        self.assertEqual(inactive, active)

    def test_activated_form_changes_only_the_common_rules_and_cost_rubric(self):
        from judge import lanes
        from judge.prompts import load_system_prompt
        prompts = {}
        for name, manifest in (("inactive", self.inactive), ("active", self.active)):
            track = next(row for row in manifest["tracks"] if row["name"] == "sha256")
            active = switch.is_active("sha256", {"policies": track["paretoPolicies"]})
            with lanes.rubric_overrides(switch.VALIDITY_RUBRICS if active else {}):
                prompts[name] = {stage: load_system_prompt(stage, "formal-proof-v1") for stage in lanes.LANE_STAGES}
        def text(name):
            return (lanes.PROMPT_DIR / name).read_text().strip()
        for stage in lanes.LANE_STAGES:
            expected = prompts["inactive"][stage].replace(text("paired-common-v1.md"), text("paired-common-v2.md"), 1)
            if stage == "lane_cost":
                expected = expected.replace(text("lane-cost-v1.md"), text("lane-cost-v2.md"), 1)
            self.assertNotEqual(prompts["inactive"][stage], prompts["active"][stage])
            self.assertEqual(prompts["active"][stage], expected, stage)
        self.assertEqual(sorted(switch.VALIDITY_RUBRICS), ["common", "lane_cost"])
        pins = {row["path"] for row in switch.pinned_files()}
        self.assertTrue({"judge/prompts/paired-common-v2.md", "judge/prompts/lane-cost-v2.md"} <= pins)

    def test_activated_envelope_is_gate_tm_v2_with_the_reorg_markers(self):
        scoring = switch.active_evaluation_policies("sha256")["scoring"]
        self.assertEqual(scoring["id"], "hashsmash-gate-tm-v2")
        self.assertEqual(scoring["sourceCostModelId"], "collision-gates-v2")
        self.assertEqual(scoring["timeUnit"], "canonical-complete-hash-equivalents")
        self.assertEqual(scoring["reorg_policy"], switch.POLICY_ID)
        self.assertEqual(scoring["retained_result"], "yukon-retained-result-v1")
        self.assertEqual(switch.switch_policy()["activated_scoring"], scoring)
        with self.assertRaises(VerificationError):
            switch.active_evaluation_policies("poseidon")

    def test_inactive_scoring_is_the_master_envelope(self):
        for family in FAMILIES:
            policies = evaluation_policies(family)
            self.assertNotIn("retained_result", policies["scoring"])
            self.assertNotIn("reorg_policy", policies["scoring"])
        self.assertEqual(evaluation_policies("sha256")["scoring"]["id"], "hashsmash-scalar-tm-v1")
        self.assertEqual(evaluation_policies("sha256")["scoring"]["sourceCostModelId"], "collision-frontier-v5")
        for family in switch.FAMILIES:
            self.assertFalse(switch.is_active(family, {"policies": evaluation_policies(family)}))
            self.assertTrue(switch.is_active(family, {"policies": switch.active_evaluation_policies(family)}))

    def test_pipeline_accepts_only_the_base_or_activated_envelope(self):
        for policies in (evaluation_policies("blake3"), switch.active_evaluation_policies("blake3")):
            raw = json.dumps({"policies": policies, "fields": {"scores": True, "validity": True}})
            with patch.dict(os.environ, {"YUKON_EVALUATION": raw}):
                self.assertEqual(pipeline.context("blake3")["policies"], policies)
        stale = switch.active_evaluation_policies("blake3")
        stale["scoring"]["reorg_policy"] = "hashsmash-gate-cap-v8-retained-v1"
        raw = json.dumps({"policies": stale, "fields": {"scores": True, "validity": True}})
        with patch.dict(os.environ, {"YUKON_EVALUATION": raw}), self.assertRaises(ValueError):
            pipeline.context("blake3")

    def test_switch_binds_the_frozen_basis_engine_v2_and_results(self):
        frozen = switch.switch_policy()["frozen_result_scoring"]
        self.assertEqual(frozen["scoring_policy"]["sha256"], BASIS_SHA256)
        self.assertEqual(frozen["prompt"]["sha256"], ENGINE_V2_SHA256)
        self.assertEqual(sha256_bytes((ROOT / pins.BASIS[1]).read_bytes()), BASIS_SHA256)
        self.assertEqual(sha256_bytes((ROOT / pins.ENGINE_V2[1]).read_bytes()), ENGINE_V2_SHA256)
        expected = {"scoring_policy_id": frozen["scoring_policy"]["id"],
                    "scoring_policy_sha256": BASIS_SHA256,
                    "prompt_id": frozen["prompt"]["id"], "prompt_sha256": ENGINE_V2_SHA256}
        basis = load(pins.BASIS[1])
        by_id = {row["submission_id"]: row for row in basis["entries"]}
        total = 0
        for family, digest_ in FROZEN_RESULTS_SHA256.items():
            path = ROOT / "pareto/frozen-results" / f"{family}.json"
            self.assertEqual(sha256_bytes(path.read_bytes()), digest_)
            results = json.loads(path.read_text())
            self.assertEqual(results["state"], "frozen")
            for entry in results["entries"]:
                self.assertEqual(entry["policy"], expected)
                row = by_id[entry["identity"]["submission_id"]]
                self.assertEqual((row["track"], row["record_asset_sha256"]),
                                 (family, entry["record_asset"]["sha256"]))
            self.assertEqual(results["records_release"]["manifest_asset"]["sha256"],
                             basis["records_releases"][family]["manifest_sha256"])
            total += len(results["entries"])
        self.assertEqual(total, basis["entry_count"])
        self.assertEqual(total, 833)
        switch.verify_pins()


POST_FREEZE = {"sha256": 21, "blake3": 12}


class PostFreezeSubmissionTests(unittest.TestCase):
    """A submission absent from the frozen inventory has no result and must fail closed."""

    def test_post_freeze_records_are_bound_by_the_basis_supplement(self):
        basis = load(pins.BASIS[1])
        supplement = basis["post_freeze_supplement"]
        self.assertEqual(supplement["submission_count"], sum(POST_FREEZE.values()))
        self.assertEqual(supplement["consolidator"]["path"], "scripts/consolidate_post_freeze_reorg.py")
        self.assertEqual(supplement["consolidator"]["sha256"],
                         sha256_bytes((ROOT / supplement["consolidator"]["path"]).read_bytes()))
        counts = {family: len(load(f"pareto/frozen-results/{family}.json")["entries"]) for family in ("sha256", "sha3-256", "blake3")}
        self.assertEqual(counts, {"sha256": 490 + 21, "sha3-256": 208, "blake3": 102 + 12})

    def test_unknown_submission_fails_before_any_records_fetch(self):
        from scripts import frozen_pareto_results_v2 as lookup
        entry = load("pareto/frozen-results/sha256.json")["entries"][0]
        descriptor = {"version": "yukon-retained-result-v1", **deepcopy(entry["identity"]),
                      "destination": {"job_id": "00000000-0000-4000-8000-000000000001",
                                      "evaluation_id": "00000000-0000-4000-9000-000000000001",
                                      "packet_id": "00000000-0000-4000-a000-000000000001",
                                      "source_ref": "post-freeze"}}
        descriptor["submission_id"] = "00000000-0000-4000-8000-0000000000ff"
        raw = json.dumps({"policies": switch.active_evaluation_policies("sha256"),
                          "fields": {"scores": True, "validity": False}, "retained_result": descriptor})
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(os.environ, {"YUKON_EVALUATION": raw}), \
                patch.object(lookup.v1, "fetch_record", side_effect=AssertionError("fetched")), \
                patch.object(lookup, "ROOT", Path(directory)):
            with self.assertRaisesRegex(lookup.FrozenResultError, "matched 0 frozen entries"):
                lookup.execute_lookup("sha256", ROOT / "pareto/frozen-results/sha256.json",
                                      Path(directory) / "record", token="unused")
            self.assertFalse((Path(directory) / "record").exists())
            self.assertFalse((Path(directory) / "pareto/.yukon/scores/sha256.json").exists())


class SyntheticFixtureScoringTests(unittest.TestCase):
    """The five organizer synthetic cases through intake, engine and gate-tm-v2 projection."""

    def test_each_fixture_scores_through_the_activated_gate_track(self):
        cases = sorted(path for path in SYNTHETIC.iterdir() if path.is_dir())
        self.assertEqual(len(cases), 5)
        for case in cases:
            claim = json.loads((case / "claim.json").read_text())
            family = re.fullmatch(r"synthetic-(sha256|sha3-256|blake3)-r\d+-.+", case.name).group(1)
            track = switch.track_for(family, claim["rounds"])
            report = validate_candidate(case, track=track)
            self.assertEqual(report["gate_ledger"]["path"], "gate-ledger.json")
            result = engine.evaluate_bytes((case / "gate-ledger.json").read_bytes(),
                                           (case / "proof.md").read_bytes())
            engine.check_claim(result, report["claim"], family=family, rounds=claim["rounds"])
            metrics = {"costModelId": "collision-gates-v2", "timeUnit": engine.TIME_UNIT,
                       "timeLog2": float(result["time_log2"]),
                       "memoryLog2Bytes": float(result["memory_log2_bytes"])}
            score = switch.normalized_score(metrics)
            self.assertAlmostEqual(score, float(result["normalized_time_memory_log2"]), places=9)
            self.assertEqual(float(result["time_log2"]), claim["claim"]["time_log2"])
            # The base (inactive) track refuses the same package: no claim schema 4.
            with self.assertRaises(VerificationError):
                validate_candidate(case, track=track_for(family, claim["rounds"]))

    def test_gate_track_binds_switch_and_gate_model(self):
        track = switch.track_for("sha256", 40)
        benchmark = track.benchmark()
        self.assertEqual(benchmark["cost_model"]["id"], "collision-gates-v2")
        self.assertEqual(benchmark["scoring_policy"]["id"], "hashsmash-gate-tm-v2")
        self.assertEqual(benchmark["gate_ledger_policy"]["evaluatorPolicySha256"],
                         sha256_bytes(switch.POLICY_PATH.read_bytes()))
        self.assertEqual(benchmark["pareto_adapter"]["policies"], switch.active_evaluation_policies("sha256"))
        base = track_for("sha256", 40)
        self.assertEqual({field.name: getattr(base, field.name) for field in fields(base)},
                         {field.name: getattr(track, field.name) for field in fields(track)})
        self.assertNotEqual(track.config_sha256(), base.config_sha256())
        self.assertEqual(base.benchmark()["cost_model"]["id"], "collision-frontier-v5")


class GateCostModelTests(unittest.TestCase):
    def test_generated_tables_match_the_committed_models(self):
        generated = reference_costs()
        v1 = load("cost-models/collision-gates-v1.json")
        v2 = load("cost-models/collision-gates-v2.json")
        self.assertEqual(generated, v1["reference_gate_costs"])
        self.assertEqual(generated, v2["reference_gate_costs"])
        self.assertEqual(v2, collision_gates_v2_model())
        self.assertEqual(len(generated), 64 + 24 + 7)
        self.assertEqual(generated["sha256-r39"], 59073)
        self.assertEqual(numerator_workload_costs()[NUMERATOR_WORKLOAD_ID]["blake3-r3"], 24004)
        self.assertEqual(v2["gate_basis"]["and2"], 1)
        self.assertEqual(v2["gate_basis"]["xor2"], 1)
        self.assertEqual(v2["gate_basis"]["not"], 0)
        self.assertEqual(v2["legacy_conversions"][LEGACY_CONVERSION_ID]["gate_cap_per_covered_primitive"], 6375)

    def test_circuits_match_independent_complete_hash_implementations(self):
        messages = [bytes(32), bytes(range(32)), bytes.fromhex("ff00" * 16)]
        for rounds in (1, 39, 64):
            circuit, outputs = _sha256_circuit(rounds)
            for message in messages:
                inputs = [int.from_bytes(message[i:i + 4], "big") for i in range(0, 32, 4)]
                expected = [int.from_bytes(digest(message, "sha256", rounds)[i:i + 4], "big") for i in range(0, 32, 4)]
                self.assertEqual(circuit.evaluate_words(outputs, inputs, 32), expected)
        for rounds in (1, 24):
            circuit, outputs = _sha3_256_circuit(rounds)
            for message in messages:
                inputs = [int.from_bytes(message[i:i + 8], "little") for i in range(0, 32, 8)]
                expected = [int.from_bytes(sha3_256(message, rounds)[i:i + 8], "little") for i in range(0, 32, 8)]
                self.assertEqual(circuit.evaluate_words(outputs, inputs, 64), expected)
        for rounds in (1, 7):
            circuit, outputs = _blake3_circuit(rounds, message_bytes=32)
            for message in messages:
                inputs = [int.from_bytes(message[i:i + 4], "little") for i in range(0, 32, 4)]
                expected = [int.from_bytes(blake3(message, rounds)[i:i + 4], "little") for i in range(0, 32, 4)]
                self.assertEqual(circuit.evaluate_words(outputs, inputs, 32), expected)

    def test_every_gate_round_binds_selected_reference_and_weight(self):
        model = load("cost-models/collision-gates-v2.json")
        for family in switch.FAMILIES:
            _, low, high = FAMILIES[family]
            for rounds in range(low, high + 1):
                cost = switch.track_for(family, rounds).benchmark()["cost_model"]
                gate_count = model["reference_gate_costs"][f"{family}-r{rounds}"]
                self.assertEqual(cost["selected_reference"]["gateCount"], gate_count)
                self.assertEqual(cost["operation_weights"],
                                 {"canonical_complete_hash": 1, "boolean_gate": 1 / gate_count})

    def test_projection_and_mismatches_fail_closed(self):
        metrics = {"costModelId": "collision-gates-v2", "timeUnit": "canonical-complete-hash-equivalents",
                   "timeLog2": 80.125, "memoryLog2Bytes": 40.5}
        self.assertEqual(switch.normalized_score(metrics), 100.625)
        self.assertEqual(sha256_bytes(canonical_json_bytes(switch.gate_policy_definition())),
                         switch.GATE_POLICY_SHA256)
        for key, value in (("costModelId", "collision-frontier-v5"), ("timeUnit", "target-compressions")):
            with self.assertRaises(VerificationError):
                switch.normalized_score({**metrics, key: value})
        definition = load("scoring-policies/hashsmash-gate-tm-v2.json")
        with tempfile.TemporaryDirectory() as directory:
            for key, value in (("memoryFormulaId", "other"), ("memoryUnitBytes", 1024)):
                path = Path(directory) / "policy.json"
                path.write_bytes(canonical_json_bytes({**definition, key: value}))
                with patch.object(switch, "GATE_POLICY_PATH", path), self.assertRaises(VerificationError):
                    switch.gate_policy_definition()


class ActivationScriptTests(unittest.TestCase):
    def test_apply_writes_only_the_reviewed_artifact_and_refuses_reapplication(self):
        inactive = manifest_forms.inactive_manifest_text()
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "benchmark.json"
            artifact = Path(directory) / "activated.json"
            manifest.write_text(inactive)
            shutil.copyfile(activation.ACTIVATED, artifact)
            with patch.object(activation, "MANIFEST", manifest), patch.object(activation, "ACTIVATED", artifact):
                self.assertEqual(activation.main(["apply"]), 0)
                self.assertEqual(manifest.read_bytes(), artifact.read_bytes())
                self.assertEqual(activation.main(["--check"]), 0)  # already applied
                with self.assertRaises(SystemExit):
                    activation.main(["apply"])
            stale = json.loads(artifact.read_text())
            stale["tracks"][0]["description"] = "edited"
            artifact.write_text(json.dumps(stale))
            manifest.write_text(inactive)
            with patch.object(activation, "MANIFEST", manifest), patch.object(activation, "ACTIVATED", artifact):
                self.assertEqual(activation.main(["--check"]), 1)
                self.assertEqual(activation.main(["apply"]), 1)
                self.assertEqual(manifest.read_text(), inactive)


if __name__ == "__main__":
    unittest.main()
