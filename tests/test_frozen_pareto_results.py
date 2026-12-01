"""Offline tests for retained-result lookup; no participant or provider execution."""

from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from pareto.gate_ledger import active_evaluation_policies
from pareto.scoring import evaluation_policies, retained_evaluation_policies
from scripts import frozen_pareto_results as frozen, pareto_pipeline
from scripts.stage_pareto_score import stage
from verifier.io import canonical_json_bytes, sha256_bytes

from tests import manifest_forms


ROOT = Path(__file__).resolve().parents[1]
UUIDS = [f"00000000-0000-4000-8000-{index:012d}" for index in range(1, 20)]


def evidence(offset=0, *, validity=False):
    row = {
        "result_id": UUIDS[offset],
        "evaluation_id": UUIDS[offset + 1],
        "policy_version_id": UUIDS[offset + 2],
        "source_ref": f"source-{offset}",
        "job_id": UUIDS[offset + 3],
        "commit_sha": f"commit-{offset}",
    }
    if validity:
        row["valid"] = True
    return row


def descriptor():
    return {
        "version": frozen.RETAINED_VERSION,
        "benchmark_id": UUIDS[8],
        "submission_id": UUIDS[9],
        "candidate_key": "digest:" + "1" * 64,
        "packet_id": UUIDS[10],
        "score": evidence(0),
        "validity": evidence(4, validity=True),
        "destination": {
            "job_id": UUIDS[11],
            "evaluation_id": UUIDS[12],
            "packet_id": UUIDS[13],
            "source_ref": "destination-source",
        },
    }


def evaluation(*, retained=True, fields=None):
    value = {
        "policies": (
            retained_evaluation_policies("sha256")
            if retained else evaluation_policies("sha256")
        ),
        "fields": fields or {"scores": True, "validity": False},
    }
    if retained:
        value["retained_result"] = descriptor()
    return value


def switch_evaluation():
    value = evaluation()
    value["policies"] = active_evaluation_policies("sha256")
    return value


class RecordsFixture:
    def __init__(self):
        self.token = "fixture-read-token"
        self.record = b"PK\x03\x04fixture full record bundle"
        self.record_asset = {
            "id": 102,
            "name": f"{UUIDS[9]}.zip",
            "sha256": sha256_bytes(self.record),
        }
        self.release_manifest_value = {
            "schema_version": frozen.RELEASE_VERSION,
            "repository": "owner/private-records",
            "release_id": 17,
            "release_tag": "hashsmash-reorg-records-v1",
            "assets": [{"submission_id": UUIDS[9], "asset": self.record_asset}],
        }
        self.release_manifest = canonical_json_bytes(self.release_manifest_value)
        self.manifest_asset = {
            "id": 101,
            "name": "records-release-manifest.json",
            "sha256": sha256_bytes(self.release_manifest),
        }
        self.results = {
            "schema_version": frozen.RESULTS_VERSION,
            "state": "frozen",
            "track": "sha256",
            "records_release": {
                "repository": "owner/private-records",
                "id": 17,
                "tag": "hashsmash-reorg-records-v1",
                "manifest_asset": self.manifest_asset,
            },
            "entries": [{
                "identity": frozen.descriptor_identity(descriptor()),
                "method": "hybrid_a_c",
                "time_log2": 71.25,
                "memory_log2_bytes": 24.0,
                "score": [39, 75.25],
                "policy": {
                    "scoring_policy_id": "hashsmash-score-only-free-judgment-v5-gate-caps-v7",
                    "scoring_policy_sha256": "d31c48bf3de86a620b0a2def923cb6d959cbdf615f0d9196c8f1da35587f382b",
                    "prompt_id": "score-only-v5-gate-caps-v8",
                    "prompt_sha256": "e3c9d70814a93e0a3ed8af8795911e387fb5d8232af5c50a648facb273cc80d6",
                },
                "record_asset": self.record_asset,
            }],
        }
        self.requests = []
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                fixture.requests.append((self.path, self.headers.get("Authorization")))
                if self.headers.get("Authorization") != f"Bearer {fixture.token}":
                    self.send_error(403)
                    return
                if self.path.endswith("/releases/17"):
                    body = json.dumps({
                        "id": 17,
                        "tag_name": "hashsmash-reorg-records-v1",
                        "assets": [
                            {"id": fixture.manifest_asset["id"], "name": fixture.manifest_asset["name"]},
                            {"id": fixture.record_asset["id"], "name": fixture.record_asset["name"]},
                        ],
                    }).encode()
                    content_type = "application/json"
                elif self.path.endswith("/releases/assets/101"):
                    body = fixture.release_manifest
                    content_type = "application/json"
                elif self.path.endswith("/releases/assets/102"):
                    body = fixture.record
                    content_type = "application/octet-stream"
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.api_base = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


class DescriptorTests(unittest.TestCase):
    def test_descriptor_is_echoed_exactly(self):
        row = descriptor()
        fixture = RecordsFixture()
        self.addCleanup(fixture.close)
        result = frozen.score_result(fixture.results["entries"][0], row)
        self.assertEqual(result["derived_from"], row)
        self.assertIs(result["derived_from"], row)

    def test_descriptor_presence_is_closed_and_scoring_only(self):
        self.assertFalse(frozen.classify_evaluation(json.dumps(evaluation(retained=False))))
        self.assertTrue(frozen.classify_evaluation(json.dumps(evaluation()), family="sha256"))
        for fields in (
            {"scores": True, "validity": True},
            {"scores": False, "validity": True},
        ):
            with self.assertRaises(frozen.FrozenResultError):
                frozen.classify_evaluation(json.dumps(evaluation(fields=fields)))
        wrong = evaluation()
        wrong["policies"] = evaluation_policies("sha256")
        with self.assertRaisesRegex(frozen.FrozenResultError, "retained-result policy"):
            frozen.classify_evaluation(json.dumps(wrong), family="sha256")
        malformed = evaluation()
        malformed["retained_result"]["extra"] = True
        with self.assertRaises(frozen.FrozenResultError):
            frozen.classify_evaluation(json.dumps(malformed))

    def test_pareto_adapter_accepts_the_inactive_retained_policy_envelope(self):
        # The adapter now accepts only the superseding gate-ledger switch envelope.
        with patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(switch_evaluation())}):
            self.assertEqual(pareto_pipeline.context("sha256"), switch_evaluation())
        with patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(evaluation())}):
            with self.assertRaisesRegex(ValueError, "does not support"):
                pareto_pipeline.context("sha256")

    def test_descriptor_can_never_fall_through_to_a_live_pipeline_phase(self):
        with patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(switch_evaluation())}), \
                patch.object(pareto_pipeline, "select_track",
                             side_effect=AssertionError("must not inspect a candidate")):
            with self.assertRaisesRegex(ValueError, "frozen lookup"):
                pareto_pipeline.run("intake", "sha256")

    def test_every_original_identity_mismatch_fails_selection(self):
        fixture = RecordsFixture()
        self.addCleanup(fixture.close)
        base = fixture.results["entries"][0]["identity"]
        mutations = []
        for field in ("benchmark_id", "submission_id", "candidate_key", "packet_id"):
            changed = deepcopy(base)
            changed[field] = (
                "archive:" + "4" * 64 if field == "candidate_key" else UUIDS[14]
            )
            mutations.append((field, changed))
        for lane in ("score", "validity"):
            for field in base[lane]:
                changed = deepcopy(base)
                changed[lane][field] = (
                    False if field == "valid"
                    else UUIDS[15] if field.endswith("_id")
                    else "different"
                )
                mutations.append((f"{lane}.{field}", changed))
        for name, changed in mutations:
            with self.subTest(name=name):
                results = deepcopy(fixture.results)
                results["entries"][0]["identity"] = changed
                with self.assertRaisesRegex(frozen.FrozenResultError, "matched 0"):
                    frozen.select_entry(results, descriptor())

    def test_missing_entry_fails(self):
        fixture = RecordsFixture()
        self.addCleanup(fixture.close)
        fixture.results["entries"] = []
        with self.assertRaisesRegex(frozen.FrozenResultError, "matched 0"):
            frozen.select_entry(fixture.results, descriptor())


class LookupTests(unittest.TestCase):
    def setUp(self):
        self.fixture = RecordsFixture()
        self.addCleanup(self.fixture.close)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.results_path = self.root / "results.json"
        self.results_path.write_bytes(canonical_json_bytes(self.fixture.results))

    def test_fake_private_release_lookup_writes_record_and_exact_score(self):
        env = json.dumps(evaluation())
        destination = self.root / "record"
        with patch.object(frozen, "ROOT", self.root), patch.dict(
            os.environ, {"YUKON_EVALUATION": env}, clear=False
        ):
            result = frozen.execute_lookup(
                "sha256", self.results_path, destination,
                token=self.fixture.token, api_base=self.fixture.api_base,
            )
        self.assertEqual((destination / self.fixture.record_asset["name"]).read_bytes(), self.fixture.record)
        written = json.loads((self.root / "pareto/.yukon/scores/sha256.json").read_bytes())
        self.assertEqual(written, result)
        self.assertEqual(written["derived_from"], descriptor())
        self.assertEqual(written["scores"], [39, 75.25])
        self.assertEqual(len(self.fixture.requests), 3)
        self.assertTrue(all(auth == f"Bearer {self.fixture.token}" for _, auth in self.fixture.requests))

    def test_manifest_and_record_hash_mismatches_fail(self):
        self.fixture.release_manifest += b" "
        with self.assertRaisesRegex(frozen.FrozenResultError, "SHA-256"):
            frozen.fetch_record(
                self.fixture.results, self.fixture.results["entries"][0],
                token=self.fixture.token, api_base=self.fixture.api_base,
            )
        self.fixture.release_manifest = canonical_json_bytes(self.fixture.release_manifest_value)
        self.fixture.record = b"corrupted"
        with self.assertRaisesRegex(frozen.FrozenResultError, "SHA-256"):
            frozen.fetch_record(
                self.fixture.results, self.fixture.results["entries"][0],
                token=self.fixture.token, api_base=self.fixture.api_base,
            )

    def test_draft_and_noncanonical_files_fail_closed(self):
        draft = self.results_path.with_name("draft.json")
        draft.write_bytes(canonical_json_bytes({
            "entries": [], "records_release": None, "schema_version": frozen.RESULTS_VERSION,
            "state": "draft", "track": "sha256",
        }))
        value = frozen.load_results(draft, expected_track="sha256")
        self.assertEqual(value["state"], "draft")
        with self.assertRaisesRegex(frozen.FrozenResultError, "draft"):
            frozen.fetch_record(
                value, {}, token=self.fixture.token, api_base=self.fixture.api_base
            )
        self.results_path.write_text(json.dumps(self.fixture.results, indent=2))
        with self.assertRaisesRegex(frozen.FrozenResultError, "canonical"):
            frozen.load_results(self.results_path, expected_track="sha256")


class WorkflowContractTests(unittest.TestCase):
    def test_token_is_confined_to_frozen_fetch_step(self):
        workflow = (ROOT / ".github/workflows/pareto-review.yml").read_text()
        retained, live = workflow.split("  retained:\n", 1)[1].split("  intake:\n", 1)
        fetch, after = retained.split("      - name: Fetch and verify frozen result record\n", 1)[1].split("      - name:", 1)
        self.assertIn("HASHSMASH_RECORDS_READ_TOKEN:", fetch)
        self.assertNotIn("HASHSMASH_RECORDS_READ_TOKEN", after)
        self.assertNotIn("HASHSMASH_RECORDS_READ_TOKEN", live)
        self.assertIn("if: needs.classify.outputs.retained == 'true'", retained)
        self.assertIn("if: needs.classify.outputs.retained != 'true'", workflow)
        self.assertNotIn("pareto_pipeline.py", retained)

    def test_artifact_selection_and_archive_policy_are_distinct(self):
        # Retention is selected only by the activated manifest, for the three reorg families.
        inactive = manifest_forms.inactive_manifest()
        self.assertFalse(any("artifactArchive" in track["runner"] for track in inactive["tracks"]))
        self.assertFalse(any("maxConcurrentWorkflows" in track["runner"] for track in inactive["tracks"]))
        manifest = json.loads((ROOT / "pareto/activation/benchmark.json").read_text())
        for track in manifest["tracks"]:
            runner = track["runner"]
            if track["name"] == "poseidon":
                self.assertNotIn("artifactArchive", runner)
                self.assertNotIn("maxConcurrentWorkflows", runner)
                continue
            self.assertEqual(runner["artifactArchive"]["names"], ["reorg-judgment-record"])
            self.assertEqual(runner["maxConcurrentWorkflows"], 8)
            self.assertNotEqual(runner["scoreArtifactName"], "reorg-judgment-record")
        workflow = (ROOT / ".github/workflows/pareto-review.yml").read_text()
        self.assertEqual(workflow.count("name: reorg-judgment-record"), 1)

    def test_live_submission_and_baseline_route_remain_descriptorless(self):
        for fields in (
            {"scores": True, "validity": True},
            {"scores": True, "validity": False},
        ):
            value = evaluation(retained=False, fields=fields)
            self.assertFalse(frozen.classify_evaluation(json.dumps(value)))
        self.assertTrue(all(
            "retained_result" not in track["paretoPolicies"]["scoring"]
            for track in manifest_forms.inactive_manifest()["tracks"]
        ))
        prospective = json.loads(
            (ROOT / "pareto/reorg-policies/hashsmash-gate-cap-v8-retained-v1.json").read_text()
        )
        self.assertEqual(prospective["activation"], "inactive")
        self.assertEqual(
            prospective["manifest_overlay"]["paretoPolicies"]["scoring"]["retained_result"],
            frozen.RETAINED_VERSION,
        )

    def test_pareto_workflow_yaml_syntax(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML is unavailable")
        paths = [
            ROOT / ".github/workflows/pareto-review.yml",
            ROOT / ".github/workflows/pareto-sha256.yml",
            ROOT / ".github/workflows/pareto-sha3-256.yml",
            ROOT / ".github/workflows/pareto-blake3.yml",
            ROOT / ".github/workflows/pareto-poseidon.yml",
        ]
        for path in paths:
            with self.subTest(path=path.name):
                self.assertIsNotNone(yaml.compose(path.read_text()))

    def test_score_staging_requires_the_exact_echo(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "pareto/.yukon/scores").mkdir(parents=True)
            source_manifest = json.loads((ROOT / "pareto/benchmark.json").read_text())
            (root / "pareto/benchmark.json").write_text(json.dumps(source_manifest))
            value = {"scores": [39, 75.25], "derived_from": descriptor()}
            (root / "pareto/.yukon/scores/sha256.json").write_text(json.dumps(value))
            with patch("scripts.stage_pareto_score.ROOT", root), patch.dict(
                os.environ, {"YUKON_EVALUATION": json.dumps(evaluation())}
            ):
                stage("sha256", root / "staged")
            value["derived_from"]["packet_id"] = UUIDS[16]
            (root / "pareto/.yukon/scores/sha256.json").write_text(json.dumps(value))
            with patch("scripts.stage_pareto_score.ROOT", root), patch.dict(
                os.environ, {"YUKON_EVALUATION": json.dumps(evaluation())}
            ), self.assertRaisesRegex(ValueError, "exactly echo"):
                stage("sha256", root / "rejected")


if __name__ == "__main__":
    unittest.main()
