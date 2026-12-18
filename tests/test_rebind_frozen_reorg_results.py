"""Offline tests for rebinding frozen reorg results to published releases."""

import hashlib
from pathlib import Path
import tempfile
import unittest
from urllib import request

from scripts import rebind_frozen_reorg_results as rebind


def sha(data):
    return hashlib.sha256(data).hexdigest()


class RebindTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.local = Path(self.directory.name)
        self.bundle = b"PK fixture bundle"
        self.manifest = b"{}\n"
        (self.local / "a.zip").write_bytes(self.bundle)
        (self.local / rebind.MANIFEST_NAME).write_bytes(self.manifest)
        self.results = {"entries": [{"record_asset": {"id": 2, "name": "a.zip", "sha256": sha(self.bundle)}}]}

    def release(self, bundle_digest=None, extra=()):
        assets = [
            {"id": 11, "name": "a.zip", "state": "uploaded", "size": len(self.bundle),
             "digest": "sha256:" + (bundle_digest or sha(self.bundle))},
            {"id": 10, "name": rebind.MANIFEST_NAME, "state": "uploaded", "size": len(self.manifest),
             "digest": "sha256:" + sha(self.manifest)},
        ]
        return {"tag_name": "t", "assets": assets + list(extra)}

    def test_published_assets_map_to_real_ids(self):
        assets, checked, matches = rebind.verify_assets(
            "sha256", self.release(), self.results, self.local, None, self.manifest)
        self.assertEqual(assets["a.zip"]["id"], 11)
        self.assertEqual(checked, {"digest": 2})
        self.assertTrue(matches)
        _, _, matches = rebind.verify_assets(
            "sha256", self.release(), self.results, self.local, None, b"other")
        self.assertFalse(matches)

    def test_digest_mismatch_and_extra_assets_fail(self):
        with self.assertRaisesRegex(rebind.RebindError, "differs from the local bundle"):
            rebind.verify_assets("sha256", self.release("0" * 64), self.results, self.local, None, self.manifest)
        extra = {"id": 12, "name": "b.zip", "state": "uploaded", "size": 1, "digest": "sha256:" + "0" * 64}
        with self.assertRaisesRegex(rebind.RebindError, "asset names differ"):
            rebind.verify_assets("sha256", self.release(extra=[extra]), self.results, self.local, None, self.manifest)

    def test_downloaded_bytes_are_checked(self):
        downloads = self.local / "downloads"
        (downloads / "t").mkdir(parents=True)
        (downloads / "t" / "a.zip").write_bytes(self.bundle + b"x")
        (downloads / "t" / rebind.MANIFEST_NAME).write_bytes(self.manifest)
        with self.assertRaisesRegex(rebind.RebindError, "downloaded bytes differ"):
            rebind.verify_assets("sha256", self.release(), self.results, self.local, downloads, self.manifest)

    def test_basis_policy_binds_basis_and_engine(self):
        policy = rebind.basis_policy(b"basis")
        self.assertEqual(policy["scoring_policy_id"], rebind.BASIS_ID)
        self.assertEqual(policy["scoring_policy_sha256"], sha(b"basis"))
        self.assertEqual(policy["prompt_id"], rebind.v2.ENGINE_VERSION)

    def test_basis_binds_a_post_freeze_supplement_only_when_present(self):
        (self.local / "relabel-proof-v1.json").write_bytes(b"{}")
        (self.local / "final-results-v1.json").write_bytes(b"{}")
        without = rebind.basis_document(self.local, {"records": []}, {}, {})
        self.assertNotIn("post_freeze_supplement", without)
        supplement = b'{"consolidator": {"path": "p", "sha256": "s"}, "submission_ids": ["a", "b"]}'
        (self.local / rebind.SUPPLEMENT_NAME).write_bytes(supplement)
        value = rebind.basis_document(self.local, {"records": []}, {}, {})
        self.assertEqual(value["post_freeze_supplement"], {
            "consolidator": {"path": "p", "sha256": "s"}, "sha256": sha(supplement), "submission_count": 2})
        self.assertEqual({key: item for key, item in value.items() if key != "post_freeze_supplement"}, without)

    def test_fake_transport_serves_only_the_named_repository(self):
        fake = rebind.FakeTransport("owner/repo", {5: {"id": 5}}, {7: b"bytes"}, "tok")
        self.addCleanup(fake.close)
        headers = {"Authorization": "Bearer tok"}
        url = f"{fake.api_base}/repos/owner/repo/releases/assets/7"
        with request.urlopen(request.Request(url, headers=headers)) as response:
            self.assertEqual(response.read(), b"bytes")
        with self.assertRaises(Exception):
            request.urlopen(request.Request(f"{fake.api_base}/repos/other/repo/releases/5", headers=headers))


if __name__ == "__main__":
    unittest.main()
