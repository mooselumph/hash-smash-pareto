"""Offline tests for the post-freeze consolidation helpers; no participant or provider execution."""

import json
from pathlib import Path
import tempfile
import unittest

from scripts import consolidate_post_freeze_reorg as post


ACCEPTED = "00000000-0000-4000-8000-000000000001"
REJECTED = "00000000-0000-4000-8000-000000000002"


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.family = self.root / post.TIGHTEN / "F0001"
        self.family.mkdir(parents=True)

    def write(self, identity, verdict, *, ledger=True):
        (self.family / f"{identity}.verdict.json").write_text(json.dumps(
            {"submission_id": identity, "verdict": verdict, "issues": ["x"] if verdict == "reject" else []}))
        if ledger:
            (self.family / f"{identity}.ledger.json").write_text("{}")
            (self.family / f"{identity}.evaluation.json").write_text("{}")

    def test_rejected_verdicts_are_recorded_and_never_selected(self):
        self.write(ACCEPTED, "accept")
        self.write(REJECTED, "reject", ledger=False)
        selected, conflicts, rejected = post.discover(self.root, {ACCEPTED, REJECTED})
        self.assertEqual(conflicts, [])
        self.assertEqual([row["submission_id"] for row in rejected], [REJECTED])
        self.assertEqual(rejected[0]["issues"], ["x"])
        self.assertFalse(selected[ACCEPTED]["chosen"]["verdict"].get("_rejected"))
        self.assertTrue(selected[REJECTED]["chosen"]["verdict"]["_rejected"])

    def test_unknown_submission_verdict_fails(self):
        self.write(ACCEPTED, "accept")
        with self.assertRaisesRegex(post.BuildError, "unknown or mismatched"):
            post.discover(self.root, {REJECTED})

    def test_unsupported_decision_fails(self):
        self.write(ACCEPTED, "maybe")
        with self.assertRaisesRegex(post.BuildError, "unsupported verdict"):
            post.discover(self.root, {ACCEPTED})


class PinTests(unittest.TestCase):
    def test_base_identities_are_the_provenance_pins(self):
        text = (Path(__file__).resolve().parents[1] / "reorg/PROVENANCE.md").read_text()
        self.assertIn(post.BASE_FINAL_SHA256, text)
        self.assertIn(post.BASE_RELABEL_SHA256, text)


if __name__ == "__main__":
    unittest.main()
