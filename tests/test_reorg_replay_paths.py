"""Offline tests for the score-only reorg paths outside the frozen 800: AI-invalid packets and
packet-less historical failures. No participant code, provider call or records fetch."""

from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from pareto import gate_ledger as switch
from pareto.gate_ledger import track_for as gate_track_for
from pareto.targets import track_for
from scripts import build_retained_invalid_inventory as builder
from scripts import frozen_pareto_results_v2 as lookup
from scripts import pareto_pipeline as pipeline
from scripts.hashsmash_pipeline import RunPaths
from scripts.stage_pareto_score import stage
from tests.helpers import candidate_fixture
from verifier.io import canonical_json_bytes, sha256_bytes

ROOT = Path(__file__).resolve().parents[1]
FAMILIES = ("sha256", "sha3-256", "blake3")
COUNTS = {"sha256": 319, "sha3-256": 28, "blake3": 52}
# Organizer storage: the saved 2026-12-01 production submissions snapshot (subs-<benchmark>.json).
SNAPSHOT = Path(os.environ.get("HASHSMASH_PROD_SNAPSHOT_DIR", "/nonexistent"))


def load(relative):
    return json.loads((ROOT / relative).read_text())


def descriptor(entry, number=1):
    return {"version": "yukon-retained-result-v1", **deepcopy(entry["identity"]),
            "destination": {"job_id": f"00000000-0000-4000-8000-{number:012d}",
                            "evaluation_id": f"00000000-0000-4000-9000-{number:012d}",
                            "packet_id": f"00000000-0000-4000-a000-{number:012d}",
                            "source_ref": "reorg-destination"}}


def retained(family, value):
    return json.dumps({"policies": switch.active_evaluation_policies(family),
                       "fields": {"scores": True, "validity": False}, "retained_result": value})


class InventoryTests(unittest.TestCase):
    def test_committed_inventories_are_canonical_invalid_and_disjoint_from_frozen(self):
        for family in FAMILIES:
            with self.subTest(family=family):
                path = ROOT / "pareto/retained-invalid" / f"{family}.json"
                inventory, raw = lookup.load_invalid_inventory(path, family=family)
                self.assertEqual(len(inventory["entries"]), COUNTS[family])
                frozen = load(f"pareto/frozen-results/{family}.json")
                benchmark = {entry["identity"]["benchmark_id"] for entry in frozen["entries"]}
                self.assertEqual(benchmark, {inventory["benchmark_id"]})
                ids = [entry["identity"]["submission_id"] for entry in inventory["entries"]]
                self.assertEqual(ids, sorted(ids))
                self.assertFalse(set(ids) & {entry["identity"]["submission_id"] for entry in frozen["entries"]})
                for entry in inventory["entries"]:
                    self.assertIs(entry["identity"]["validity"]["valid"], False)
                    self.assertIsNone(entry["original"]["scores"])

    def test_builder_reproduces_the_committed_bytes_from_the_snapshot(self):
        if not SNAPSHOT.is_dir():
            self.skipTest("set HASHSMASH_PROD_SNAPSHOT_DIR to the saved production snapshot")
        for family, data in builder.build(SNAPSHOT).items():
            self.assertEqual(data, (ROOT / "pareto/retained-invalid" / f"{family}.json").read_bytes())

    def test_inventory_validation_fails_closed(self):
        path = ROOT / "pareto/retained-invalid/blake3.json"
        value = json.loads(path.read_text())
        cases = {
            "valid identity": lambda v: v["entries"][0]["identity"]["validity"].update(valid=True),
            "non-null scores": lambda v: v["entries"][0]["original"].update(scores=[3, 120.0]),
            "duplicate": lambda v: v["entries"].append(deepcopy(v["entries"][0])),
            "other benchmark": lambda v: v["entries"][0]["identity"].update(
                benchmark_id="00000000-0000-4000-8000-000000000999"),
            "wrong track": lambda v: v.update(track="sha256"),
            "extra field": lambda v: v["entries"][0].update(record="x"),
        }
        with tempfile.TemporaryDirectory() as directory:
            for name, mutate in cases.items():
                with self.subTest(name):
                    broken = deepcopy(value)
                    mutate(broken)
                    target = Path(directory) / f"{name}.json"
                    target.write_bytes(canonical_json_bytes(broken))
                    with self.assertRaises(lookup.FrozenResultError):
                        lookup.load_invalid_inventory(target, family="blake3")
            target = Path(directory) / "pretty.json"
            target.write_text(json.dumps(value, indent=1))
            with self.assertRaisesRegex(lookup.FrozenResultError, "canonical"):
                lookup.load_invalid_inventory(target, family="blake3")


class InvalidLookupTests(unittest.TestCase):
    def run_lookup(self, family, value, root):
        with patch.dict(os.environ, {"YUKON_EVALUATION": retained(family, value)}), \
                patch.object(lookup.v1, "fetch_record", side_effect=AssertionError("fetched")), \
                patch.object(lookup, "ROOT", root):
            return lookup.execute_lookup(family, ROOT / f"pareto/frozen-results/{family}.json",
                                         root / "record", token=None)

    def test_listed_invalid_packet_returns_the_unchanged_null_score_without_fetch(self):
        for family in FAMILIES:
            with self.subTest(family=family), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                path = ROOT / "pareto/retained-invalid" / f"{family}.json"
                raw = path.read_bytes()
                entry = json.loads(raw)["entries"][-1]
                value = descriptor(entry)
                result = self.run_lookup(family, value, root)
                self.assertIsNone(result["scores"])
                self.assertEqual(result["derived_from"], value)
                self.assertNotIn("valid", result)
                record = root / "record" / f"{entry['identity']['submission_id']}.retained-invalid.json"
                expected = canonical_json_bytes({
                    "schema_version": "hashsmash-retained-invalid-record-v1", "track": family,
                    "inventory": {"path": f"pareto/retained-invalid/{family}.json", "sha256": sha256_bytes(raw)},
                    "entry": entry})
                self.assertEqual(record.read_bytes(), expected)
                self.assertGreater(len(expected), 0)
                self.assertEqual([p.name for p in (root / "record").iterdir()], [record.name])
                self.assertEqual(result["metrics"], {"method": "retained_invalid",
                                                     "inventorySha256": sha256_bytes(raw),
                                                     "recordSha256": sha256_bytes(expected)})
                written = json.loads((root / f"pareto/.yukon/scores/{family}.json").read_text())
                self.assertEqual(written, result)

    def test_every_identity_mismatch_and_unknown_invalid_descriptor_fails_closed(self):
        entry = load("pareto/retained-invalid/sha256.json")["entries"][0]
        mutations = {
            "submission": lambda v: v.update(submission_id="00000000-0000-4000-8000-0000000000ff"),
            "packet": lambda v: v.update(packet_id="00000000-0000-4000-8000-0000000000fe"),
            "candidate": lambda v: v.update(candidate_key="digest:" + "0" * 64),
            "score result": lambda v: v["score"].update(result_id="00000000-0000-4000-8000-0000000000fd"),
            "validity job": lambda v: v["validity"].update(job_id="00000000-0000-4000-8000-0000000000fc"),
            "score commit": lambda v: v["score"].update(commit_sha="0" * 40),
            "policy": lambda v: v["validity"].update(policy_version_id="00000000-0000-4000-8000-0000000000fb"),
            "benchmark": lambda v: v.update(benchmark_id="00000000-0000-4000-8000-0000000000fa"),
        }
        for name, mutate in mutations.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                value = descriptor(entry)
                mutate(value)
                with self.assertRaisesRegex(lookup.FrozenResultError, "matched 0 inventory entries"):
                    self.run_lookup("sha256", value, Path(directory))
                self.assertFalse((Path(directory) / "record").exists())
                self.assertFalse((Path(directory) / "pareto/.yukon/scores/sha256.json").exists())

    def test_inventory_of_another_family_never_matches(self):
        entry = load("pareto/retained-invalid/blake3.json")["entries"][0]
        with tempfile.TemporaryDirectory() as directory, \
                self.assertRaisesRegex(lookup.FrozenResultError, "matched 0 inventory entries"):
            self.run_lookup("sha256", descriptor(entry), Path(directory))

    def test_valid_flag_routes_between_inventories_and_cannot_cross(self):
        frozen = load("pareto/frozen-results/sha256.json")["entries"][0]
        flipped = descriptor(frozen)
        flipped["validity"]["valid"] = False
        with tempfile.TemporaryDirectory() as directory, \
                self.assertRaisesRegex(lookup.FrozenResultError, "matched 0 inventory entries"):
            self.run_lookup("sha256", flipped, Path(directory))
        invalid = descriptor(load("pareto/retained-invalid/sha256.json")["entries"][0])
        invalid["validity"]["valid"] = True
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(os.environ, {"YUKON_EVALUATION": retained("sha256", invalid)}), \
                patch.object(lookup.v1, "fetch_record", side_effect=AssertionError("fetched")), \
                patch.object(lookup, "ROOT", Path(directory)), \
                self.assertRaisesRegex(lookup.FrozenResultError, "matched 0 frozen entries"):
            lookup.execute_lookup("sha256", ROOT / "pareto/frozen-results/sha256.json",
                                  Path(directory) / "record", token="unused")

    def test_existing_record_destination_and_missing_token_fail(self):
        entry = load("pareto/retained-invalid/sha3-256.json")["entries"][0]
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "record").mkdir()
            with self.assertRaisesRegex(lookup.FrozenResultError, "already exists"):
                self.run_lookup("sha3-256", descriptor(entry), Path(directory))
        valid = descriptor(load("pareto/frozen-results/sha3-256.json")["entries"][0])
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(os.environ, {"YUKON_EVALUATION": retained("sha3-256", valid)}), \
                self.assertRaisesRegex(lookup.FrozenResultError, "HASHSMASH_RECORDS_READ_TOKEN is required"):
            lookup.execute_lookup("sha3-256", ROOT / "pareto/frozen-results/sha3-256.json",
                                  Path(directory) / "record", token=None)

    def test_cli_classifies_and_needs_no_token_for_invalid(self):
        entry = load("pareto/retained-invalid/blake3.json")["entries"][0]
        value = retained("blake3", descriptor(entry))
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "github-output"
            with patch.dict(os.environ, {"YUKON_EVALUATION": value}):
                self.assertEqual(lookup.main(["classify", "--family", "blake3", "--github-output", str(output)]), 0)
            self.assertEqual(output.read_text(), "retained=true\nretained_invalid=true\ngate_ledger=false\n")
            environment = {key: item for key, item in os.environ.items() if key != lookup.TOKEN_ENV}
            environment["YUKON_EVALUATION"] = value
            with patch.dict(os.environ, environment, clear=True), patch.object(lookup, "ROOT", Path(directory)), \
                    patch.object(lookup.v1, "fetch_record", side_effect=AssertionError("fetched")):
                self.assertEqual(lookup.main(["lookup", "--family", "blake3", "--record-destination",
                                              str(Path(directory) / "record")]), 0)
            frozen = retained("blake3", descriptor(load("pareto/frozen-results/blake3.json")["entries"][0]))
            output.unlink()
            with patch.dict(os.environ, {"YUKON_EVALUATION": frozen}):
                lookup.main(["classify", "--family", "blake3", "--github-output", str(output)])
            self.assertEqual(output.read_text(), "retained=true\nretained_invalid=false\ngate_ledger=false\n")

    def test_score_staging_accepts_the_null_score_with_exact_echo(self):
        entry = load("pareto/retained-invalid/sha256.json")["entries"][0]
        value = descriptor(entry)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pareto/.yukon/scores").mkdir(parents=True)
            shutil.copy(ROOT / "pareto/benchmark.json", root / "pareto/benchmark.json")
            score = {"scores": None, "derived_from": value, "metrics": {"method": "retained_invalid"}}
            (root / "pareto/.yukon/scores/sha256.json").write_text(json.dumps(score))
            with patch("scripts.stage_pareto_score.ROOT", root), \
                    patch.dict(os.environ, {"YUKON_EVALUATION": retained("sha256", value)}):
                stage("sha256", root / "staged")
            self.assertEqual(json.loads((root / "staged/.yukon/scores/sha256.json").read_text()), score)


class WorkflowTests(unittest.TestCase):
    def test_invalid_record_step_has_no_secret_and_feeds_the_same_nonempty_upload(self):
        workflow = (ROOT / ".github/workflows/pareto-review.yml").read_text()
        retained_job = workflow.split("  retained:\n", 1)[1].split("  intake:\n", 1)[0]
        self.assertIn("retained_invalid: ${{ steps.mode.outputs.retained_invalid }}", workflow)
        fetch = retained_job.split("      - name: Fetch and verify frozen result record\n", 1)[1].split("      - name:", 1)[0]
        self.assertIn("if: needs.classify.outputs.retained_invalid != 'true'", fetch)
        invalid = retained_job.split("      - name: Build retained invalid record from the committed inventory\n", 1)[1]
        invalid = invalid.split("      - name:", 1)[0]
        self.assertIn("if: needs.classify.outputs.retained_invalid == 'true'", invalid)
        self.assertNotIn("secrets.", invalid)
        self.assertIn('--record-destination "$RUNNER_TEMP/reorg-judgment-record"', invalid)
        upload = retained_job.split("      - name: Upload reorg judgment record\n", 1)[1].split("      - name:", 1)[0]
        self.assertIn("name: reorg-judgment-record", upload)
        self.assertIn("if-no-files-found: error", upload)


class HistoricalFailureTests(unittest.TestCase):
    """A packet-less historical failure replays descriptor-less with its schema-3 claim."""

    def test_schema3_candidate_is_rejected_at_intake_before_any_provider_call(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = candidate_fixture(root, track_for("blake3", 3))
            candidate = root / "pareto/candidates/blake3"
            shutil.copytree(source, candidate)
            self.assertEqual(json.loads((candidate / "claim.json").read_text())["schema_version"], 3)
            gate = gate_track_for("blake3", 3)
            paths = RunPaths.for_track(gate, state_root=root / "pareto/.yukon", candidate=candidate)
            request = {"policies": switch.active_evaluation_policies("blake3"),
                       "fields": {"scores": True, "validity": True},
                       "admission": {"acceptedRoundCounts": [3]}}
            with patch.object(pipeline, "ROOT", root), \
                    patch.object(pipeline.original.RunPaths, "for_track", return_value=paths), \
                    patch.object(pipeline.original, "run_judge", side_effect=AssertionError("judge")) as judge, \
                    patch.object(pipeline.original, "run_score", side_effect=AssertionError("score")), \
                    patch.object(pipeline.gate_ledger, "run_accounting", side_effect=AssertionError("accounting")) as accounting, \
                    patch.object(pipeline.subprocess, "run", side_effect=AssertionError("docker")), \
                    patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(request)}):
                codes = [pipeline.run(phase, "blake3") for phase in ("intake", "judge", "accounting", "score")]
            self.assertEqual(codes, [0, 0, 0, 0])
            self.assertEqual((judge.call_count, accounting.call_count), (0, 0))
            outcome = json.loads((root / "pareto/.yukon/work/tracks/blake3-pareto/pareto-outcome.json").read_text())
            self.assertIs(outcome["valid"], False)
            self.assertIn("schema_version", outcome["reason"])
            score = json.loads((root / "pareto/.yukon/scores/blake3.json").read_text())
            self.assertIs(score["valid"], False)
            self.assertIsNone(score["scores"])


if __name__ == "__main__":
    unittest.main()
