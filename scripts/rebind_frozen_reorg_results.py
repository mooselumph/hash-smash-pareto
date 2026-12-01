#!/usr/bin/env python3
"""Rebind consolidated frozen reorg results to the published private records releases.

Offline and read-only: it consumes a saved snapshot of the release listings (and,
optionally, downloaded asset bytes), never a token. It verifies every published
asset against the locally hashed bundle, writes rebound release manifests, an
offline-ledger basis document, and v1-schema results files bound to that basis,
then exercises the frozen lookup through a fake transport.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pareto.scoring import retained_evaluation_policies
from scripts import conservative_reorg_engine_v2 as v2
from scripts import consolidate_offline_reorg as consolidate
from scripts import frozen_pareto_results as frozen
from verifier.io import atomic_write_bytes, atomic_write_json, canonical_json_bytes


SCHEMA_BASIS = "hashsmash-offline-ledger-basis-v1"
BASIS_ID = "hashsmash-offline-ledger-basis-v1"
MANIFEST_NAME = "records-release-manifest.json"
SUPPLEMENT_NAME = "post-freeze-supplement.json"
TAGS = {family: f"reorg-records-{family}-v1" for family in consolidate.TRACKS}


class RebindError(ValueError):
    """A release, bundle or results input failed verification."""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise RebindError(message)


def read_json(path: Path):
    return json.loads(path.read_text())


def releases_by_family(snapshot: Path, repository: str) -> dict[str, dict]:
    releases = read_json(snapshot / "releases.json")
    by_tag = {release["tag_name"]: release for release in releases}
    require(len(by_tag) == len(releases), "duplicate release tags")
    result = {}
    for family, tag in TAGS.items():
        release = by_tag.get(tag)
        require(release is not None, f"release {tag} is missing")
        require(not release["draft"] and not release["prerelease"], f"{tag}: not a published release")
        require(f"/repos/{repository}/releases/" in release["url"], f"{tag}: repository mismatch")
        listed = snapshot / f"assets-{release['id']}.jsonl"
        if listed.is_file():
            paged = [json.loads(line) for line in listed.read_text().splitlines() if line]
            require(sorted((a["id"], a["name"], a["digest"]) for a in paged)
                    == sorted((a["id"], a["name"], a["digest"]) for a in release["assets"]),
                    f"{tag}: release asset list differs from the paginated asset listing")
        result[family] = release
    return result


def verify_assets(family: str, release: dict, results: dict, local: Path, downloads: Path | None,
                  manifest_bytes: bytes):
    """Check every record asset's bytes; report whether the published manifest is the rebound one."""
    assets = {}
    for asset in release["assets"]:
        require(asset["name"] not in assets, f"{release['tag_name']}: duplicate asset name {asset['name']}")
        require(asset["state"] == "uploaded", f"{asset['name']}: asset not uploaded")
        require(asset["digest"].startswith("sha256:"), f"{asset['name']}: no SHA-256 digest")
        assets[asset["name"]] = asset
    expected = {entry["record_asset"]["name"]: entry for entry in results["entries"]}
    require(set(assets) == set(expected) | {MANIFEST_NAME},
            f"{release['tag_name']}: asset names differ from the results file")
    checked = Counter()
    manifest = assets[MANIFEST_NAME]
    manifest_matches = (
        manifest["digest"] == "sha256:" + sha(manifest_bytes) and manifest["size"] == len(manifest_bytes)
    )
    if downloads is not None:
        downloaded = downloads / release["tag_name"] / MANIFEST_NAME
        require(downloaded.is_file(), f"{MANIFEST_NAME}: downloaded copy missing")
        require(sha(downloaded.read_bytes()) == manifest["digest"].removeprefix("sha256:"),
                f"{MANIFEST_NAME}: downloaded bytes differ from the published digest")
        manifest_matches = manifest_matches and downloaded.read_bytes() == manifest_bytes
        checked["download"] += 1
    checked["digest"] += 1
    for name, asset in sorted(assets.items()):
        if name == MANIFEST_NAME:
            continue
        digest = asset["digest"].removeprefix("sha256:")
        local_bytes = (local / name).read_bytes()
        require(sha(local_bytes) == digest, f"{name}: published digest differs from the local bundle")
        require(asset["size"] == len(local_bytes), f"{name}: published size differs")
        require(expected[name]["record_asset"]["sha256"] == digest,
                f"{name}: published digest differs from the results-file hash")
        checked["digest"] += 1
        if downloads is not None:
            downloaded = downloads / release["tag_name"] / name
            require(downloaded.is_file(), f"{name}: downloaded copy missing")
            require(sha(downloaded.read_bytes()) == digest, f"{name}: downloaded bytes differ")
            checked["download"] += 1
    return assets, dict(checked), manifest_matches


def basis_document(consolidated: Path, final: dict, rebound: dict, manifests: dict) -> dict:
    by_id = {record["submission_id"]: record for record in final["records"]}
    rows = []
    for family, value in rebound.items():
        for entry in value["entries"]:
            record = by_id[entry["identity"]["submission_id"]]
            rows.append({
                "submission_id": record["submission_id"],
                "track": family,
                "method": record["method"],
                "method_detail": record["method_detail"],
                "frozen_method": entry["method"],
                "score": record["score"],
                "ledger_sha256": record["ledger_sha256"],
                "evaluation_sha256": record["evaluation_sha256"],
                "verdict_sha256": record["verdict_sha256"],
                "rebuilt_evidence_sha256": record["rebuilt_evidence_sha256"],
                "record_asset_sha256": entry["record_asset"]["sha256"],
            })
    rows.sort(key=lambda row: (row["track"], row["submission_id"]))
    document = {
        "schema_version": SCHEMA_BASIS,
        "basis_id": BASIS_ID,
        "statement": (
            "Scores are engine outputs on independently verified offline ledgers or "
            "conservative floors, not judge-prompt outputs. No provider call or "
            "participant execution produced them."
        ),
        "engine_v1": {"commit": v2.PINNED_V1_COMMIT, "sha256": v2.PINNED_V1_SHA256},
        "engine_v2": {"version": v2.ENGINE_VERSION, "path": "scripts/conservative_reorg_engine_v2.py",
                      "sha256": sha(Path(v2.__file__).read_bytes())},
        "consolidator": {"path": "scripts/consolidate_offline_reorg.py",
                         "sha256": sha(Path(consolidate.__file__).read_bytes())},
        "relabel_proof_sha256": sha((consolidated / "relabel-proof-v1.json").read_bytes()),
        "final_results_sha256": sha((consolidated / "final-results-v1.json").read_bytes()),
        "records_releases": {
            family: {**{key: value["records_release"][key] for key in ("repository", "id", "tag")},
                     "manifest_sha256": sha(manifests[family])}
            for family, value in rebound.items()
        },
        "entry_count": len(rows),
        "entries": rows,
    }
    supplement = consolidated / SUPPLEMENT_NAME
    if supplement.is_file():
        # Post-freeze records added by scripts/consolidate_post_freeze_reorg.py; absent for the 800.
        value = read_json(supplement)
        document["post_freeze_supplement"] = {
            "consolidator": value["consolidator"], "sha256": sha(supplement.read_bytes()),
            "submission_count": len(value["submission_ids"]),
        }
    return document


def basis_policy(basis_bytes: bytes) -> dict:
    """The v1 policy object, bound to the offline-ledger basis instead of a judge prompt."""
    return {
        "scoring_policy_id": BASIS_ID,
        "scoring_policy_sha256": sha(basis_bytes),
        "prompt_id": v2.ENGINE_VERSION,
        "prompt_sha256": sha(Path(v2.__file__).read_bytes()),
    }


class FakeTransport:
    """Serve release metadata and locally hashed assets under the real identities."""

    def __init__(self, repository: str, releases: dict[int, dict], assets: dict[int, bytes], token: str):
        self.prefix = "/repos/" + "/".join(repository.split("/"))
        self.releases, self.assets, self.token = releases, assets, token
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                if self.headers.get("Authorization") != f"Bearer {fixture.token}":
                    self.send_error(403)
                    return
                body = fixture.route(self.path)
                if body is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.api_base = f"http://127.0.0.1:{self.server.server_port}"

    def route(self, path):
        match = re.fullmatch(re.escape(self.prefix) + r"/releases/(assets/)?(\d+)", path)
        if not match:
            return None
        identity = int(match.group(2))
        if match.group(1):
            return self.assets.get(identity)
        release = self.releases.get(identity)
        return None if release is None else json.dumps(release).encode()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


def descriptor_for(record: dict, number: int) -> dict:
    return {
        "version": frozen.RETAINED_VERSION,
        **consolidate.frozen_identity(record["retained_result_predictable_original"]),
        "destination": {
            "job_id": f"00000000-0000-4000-8000-{number:012d}",
            "evaluation_id": f"00000000-0000-4000-9000-{number:012d}",
            "packet_id": f"00000000-0000-4000-a000-{number:012d}",
            "source_ref": f"offline-destination-{number}",
        },
    }


V2_RUNNER = r"""
import json, os, sys
from pathlib import Path
from unittest.mock import patch
root, request = sys.argv[1], json.loads(sys.argv[2])
sys.path.insert(0, root)
from pareto import gate_ledger
from scripts import frozen_pareto_results_v2 as lookup
policy = gate_ledger.switch_policy()
if request["frozen_result_scoring"] is not None:
    policy = {**policy, "frozen_result_scoring": request["frozen_result_scoring"]}
evaluation = {"policies": gate_ledger.active_evaluation_policies(request["family"]),
              "fields": {"scores": True, "validity": False},
              "retained_result": request["descriptor"]}
os.environ["YUKON_EVALUATION"] = json.dumps(evaluation)
try:
    with patch.object(lookup, "switch_policy", lambda: policy), \
            patch.object(lookup, "ROOT", Path(request["scratch"])):
        result = lookup.execute_lookup(request["family"], Path(request["results"]),
                                       Path(request["destination"]), token=request["token"],
                                       api_base=request["api_base"])
    print(json.dumps({"ok": True, "result": result}))
except lookup.FrozenResultError as failure:
    print(json.dumps({"ok": False, "error": str(failure)}))
"""


def run_lookup(implementation, root_v2, family, results_path, descriptor, token, api_base,
               scratch: Path, policy_override):
    destination = scratch / f"record-{len(list(scratch.iterdir()))}"
    if implementation == "v1":
        evaluation = {"policies": retained_evaluation_policies(family),
                      "fields": {"scores": True, "validity": False}, "retained_result": descriptor}
        policy_path = frozen.REORG_POLICY_PATH
        if policy_override is not None:
            value = read_json(policy_path)
            value["live_scoring"] = {
                "scoring_policy": {"id": policy_override["scoring_policy_id"],
                                   "sha256": policy_override["scoring_policy_sha256"]},
                "prompt": {"id": policy_override["prompt_id"], "sha256": policy_override["prompt_sha256"]},
            }
            policy_path = scratch / f"policy-{destination.name}.json"
            policy_path.write_text(json.dumps(value))
        try:
            with patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(evaluation)}), \
                    patch.object(frozen, "ROOT", scratch), \
                    patch.object(frozen, "REORG_POLICY_PATH", policy_path):
                result = frozen.execute_lookup(family, results_path, destination,
                                               token=token, api_base=api_base)
            return {"ok": True, "result": result}, destination
        except frozen.FrozenResultError as failure:
            return {"ok": False, "error": str(failure)}, destination
    switch = None
    if policy_override is not None:
        switch = {
            "scoring_policy": {"id": policy_override["scoring_policy_id"],
                               "sha256": policy_override["scoring_policy_sha256"]},
            "prompt": {"id": policy_override["prompt_id"], "sha256": policy_override["prompt_sha256"]},
        }
    request = {"family": family, "results": str(results_path), "descriptor": descriptor,
               "token": token, "api_base": api_base, "scratch": str(scratch),
               "destination": str(destination), "frozen_result_scoring": switch}
    completed = subprocess.run([sys.executable, "-c", V2_RUNNER, str(root_v2), json.dumps(request)],
                               capture_output=True, text=True, cwd=root_v2, check=False)
    require(completed.returncode == 0, f"v2 lookup runner failed: {completed.stderr[-2000:]}")
    return json.loads(completed.stdout), destination


def lookup_checks(rebound, manifests, placeholder_manifests, bundles, final, samples, releases,
                  results_dir: Path, root_v2: Path | None, repository: str):
    token = "offline-fixture-token"
    metadata, served = {}, {}
    for family, value in rebound.items():
        release = releases[family]
        metadata[release["id"]] = {
            "id": release["id"], "tag_name": release["tag_name"],
            "assets": [{"id": a["id"], "name": a["name"]} for a in release["assets"]],
        }
        served[value["records_release"]["manifest_asset"]["id"]] = manifests[family]
        for entry in value["entries"]:
            served[entry["record_asset"]["id"]] = bundles[entry["identity"]["submission_id"]]
    by_id = {record["submission_id"]: record for record in final["records"]}
    policy = rebound["sha256"]["entries"][0]["policy"]
    outcomes = []
    fake = FakeTransport(repository, metadata, served, token)
    try:
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            implementations = ["v1"] + (["v2"] if root_v2 is not None else [])
            for implementation in implementations:
                for number, identity in enumerate(samples):
                    record = by_id[identity]
                    family = record["family"]
                    descriptor = descriptor_for(record, number)
                    outcome, destination = run_lookup(
                        implementation, root_v2, family, results_dir / f"{family}.json", descriptor,
                        token, fake.api_base, scratch, policy)
                    require(outcome["ok"], f"{implementation} {identity}: {outcome.get('error')}")
                    result = outcome["result"]
                    downloaded = (destination / f"{identity}.zip").read_bytes()
                    require(downloaded == bundles[identity], f"{identity}: lookup bytes differ")
                    require(result["scores"] == [record["rounds"], float(record["score"])],
                            f"{identity}: score differs")
                    require(result["derived_from"] == descriptor, f"{identity}: descriptor not echoed")
                    require(result["metrics"]["scoringPolicySha256"] == policy["scoring_policy_sha256"],
                            f"{identity}: basis not echoed")
                    outcomes.append({"implementation": implementation, "submission_id": identity,
                                     "track": record["track"], "method": record["method"],
                                     "scores": result["scores"], "ok": True})
                record = by_id[samples[0]]
                family = record["family"]
                descriptor = descriptor_for(record, 999)
                negatives = []
                # The v8 identities (still pinned by the never-activated v8 switch) must not
                # match. For v2 the committed gate-ledger switch must bind the rebound basis.
                v8 = read_json(frozen.REORG_POLICY_PATH)["live_scoring"]
                stale = {"scoring_policy_id": v8["scoring_policy"]["id"],
                         "scoring_policy_sha256": v8["scoring_policy"]["sha256"],
                         "prompt_id": v8["prompt"]["id"], "prompt_sha256": v8["prompt"]["sha256"]}
                outcome, _ = run_lookup(implementation, root_v2, family, results_dir / f"{family}.json",
                                        descriptor, token, fake.api_base, scratch,
                                        None if implementation == "v1" else stale)
                negatives.append(("v8_policy_binding", outcome,
                                  "does not match the pinned prompt and scoring policy"))
                if implementation == "v2":
                    outcome, _ = run_lookup(implementation, root_v2, family, results_dir / f"{family}.json",
                                            descriptor, token, fake.api_base, scratch, None)
                    require(outcome["ok"] and outcome["result"]["metrics"]["scoringPolicySha256"]
                            == policy["scoring_policy_sha256"],
                            f"committed switch does not bind the rebound basis: {outcome}")
                    outcomes.append({"implementation": implementation, "committed_switch_binding": True,
                                     "ok": True})
                # The manifest currently published is the placeholder-bound one.
                manifest_id = rebound[family]["records_release"]["manifest_asset"]["id"]
                fake.assets[manifest_id] = placeholder_manifests[family]
                outcome, _ = run_lookup(implementation, root_v2, family, results_dir / f"{family}.json",
                                        descriptor, token, fake.api_base, scratch, policy)
                negatives.append(("published_placeholder_manifest", outcome, "failed SHA-256 verification"))
                fake.assets[manifest_id] = manifests[family]
                asset_id = next(entry["record_asset"]["id"] for entry in rebound[family]["entries"]
                                if entry["identity"]["submission_id"] == samples[0])
                fake.assets[asset_id] = bundles[samples[0]] + b"x"
                outcome, _ = run_lookup(implementation, root_v2, family, results_dir / f"{family}.json",
                                        descriptor, token, fake.api_base, scratch, policy)
                negatives.append(("tampered_record_bundle", outcome, "failed SHA-256 verification"))
                fake.assets[asset_id] = bundles[samples[0]]
                for name, outcome, needle in negatives:
                    require(not outcome["ok"] and needle in outcome["error"],
                            f"{implementation} negative {name} did not fail as expected: {outcome}")
                    outcomes.append({"implementation": implementation, "negative_check": name,
                                     "error": outcome["error"], "ok": True})
    finally:
        fake.close()
    return outcomes


def build(args) -> dict:
    consolidated = args.consolidated.resolve()
    snapshot = args.snapshot.resolve()
    output = args.output.resolve()
    repository = args.repository
    final = read_json(consolidated / "final-results-v1.json")
    staged = {family: frozen.load_results(consolidated / "frozen-results" / f"{family}.json",
                                          expected_track=family)
              for family in consolidate.TRACKS}
    releases = releases_by_family(snapshot, repository)
    downloads = snapshot / "downloads" if args.require_downloads else None
    bundles, placeholder_manifests, manifests, rebound, verification = {}, {}, {}, {}, {}
    for family, release in releases.items():
        local = consolidated / "records-release" / family
        placeholder_manifests[family] = (local / MANIFEST_NAME).read_bytes()
        listed = {asset["name"]: asset for asset in release["assets"]}
        rows, entries = [], []
        for entry in staged[family]["entries"]:
            identity = entry["identity"]["submission_id"]
            bundles[identity] = (local / f"{identity}.zip").read_bytes()
            published = listed.get(f"{identity}.zip")
            require(published is not None, f"{identity}.zip: not published in {release['tag_name']}")
            asset = {"id": published["id"], "name": published["name"], "sha256": entry["record_asset"]["sha256"]}
            rows.append({"submission_id": identity, "asset": asset})
            entries.append({**entry, "record_asset": asset})
        manifest = {"schema_version": frozen.RELEASE_VERSION, "repository": repository,
                    "release_id": release["id"], "release_tag": release["tag_name"], "assets": rows}
        manifests[family] = canonical_json_bytes(manifest)
        assets, checked, manifest_matches = verify_assets(
            family, release, staged[family], local, downloads, manifests[family])
        published_manifest = assets[MANIFEST_NAME]
        rebound[family] = {
            "schema_version": frozen.RESULTS_VERSION, "state": "frozen", "track": family,
            "records_release": {
                "repository": repository, "id": release["id"], "tag": release["tag_name"],
                "manifest_asset": {"id": published_manifest["id"], "name": MANIFEST_NAME,
                                   "sha256": sha(manifests[family])},
            },
            "entries": entries,
        }
        verification[family] = {
            "release_id": release["id"], "tag": release["tag_name"], "asset_count": len(assets),
            "checked": checked,
            "published_manifest": {"id": published_manifest["id"],
                                   "sha256": published_manifest["digest"].removeprefix("sha256:")},
            "rebound_manifest_sha256": sha(manifests[family]),
            "published_manifest_is_rebound": manifest_matches,
        }
    basis = basis_document(consolidated, final, rebound, manifests)
    basis_bytes = canonical_json_bytes(basis)
    policy = basis_policy(basis_bytes)
    for value in rebound.values():
        for entry in value["entries"]:
            entry["policy"] = policy

    schema = read_json(consolidate.FROZEN_SCHEMA_PATH)
    output.mkdir(parents=False, exist_ok=False)
    results_dir = output / "frozen-results"
    for family, value in rebound.items():
        consolidate.schema_validate(value, schema, schema)
        frozen.validate_results(value, expected_track=family)
        atomic_write_bytes(results_dir / f"{family}.json", canonical_json_bytes(value))
        frozen.load_results(results_dir / f"{family}.json", expected_track=family)
        atomic_write_bytes(output / "records-release" / family / MANIFEST_NAME, manifests[family])
        for entry in value["entries"]:
            frozen.validate_release_manifest(json.loads(manifests[family]), value["records_release"], entry)
    atomic_write_bytes(output / "offline-ledger-basis-v1.json", basis_bytes)

    samples = [row["submission_id"] for row in read_json(consolidated / "summary.json")["offline_lookups"]
               if "submission_id" in row]
    lookups = lookup_checks(rebound, manifests, placeholder_manifests, bundles, final, samples, releases,
                            results_dir, args.v2_root.resolve() if args.v2_root else None, repository)
    blocked = [family for family, row in verification.items() if not row["published_manifest_is_rebound"]]
    summary = {
        "schema_version": "hashsmash-frozen-reorg-rebind-v1",
        "repository": repository,
        "verification": verification,
        "records_checked": sum(len(value["entries"]) for value in rebound.values()),
        "basis": {"path": str(output / "offline-ledger-basis-v1.json"), "sha256": sha(basis_bytes),
                  "policy_object": policy},
        "frozen_results": {
            family: {"path": str(results_dir / f"{family}.json"),
                     "sha256": sha((results_dir / f"{family}.json").read_bytes()),
                     "entry_count": len(rebound[family]["entries"])}
            for family in rebound
        },
        "rebound_manifests": {
            family: {"path": str(output / "records-release" / family / MANIFEST_NAME),
                     "sha256": sha(manifests[family])}
            for family in rebound
        },
        "deployable": not blocked,
        "blocked_tracks": blocked,
        "blocking_reason": (
            "The published records-release-manifest.json assets are the placeholder-bound staging "
            "manifests. Replace each with the rebound manifest, then re-snapshot and rerun this "
            "rebind so manifest_asset carries the replacement's asset ID."
        ) if blocked else None,
        "offline_lookups": lookups,
        "inputs": {"consolidated": str(consolidated), "snapshot": str(snapshot),
                   "releases_json_sha256": sha((snapshot / "releases.json").read_bytes()),
                   "v2_root": str(args.v2_root) if args.v2_root else None},
        "provider_calls": 0,
        "participant_code_executions": 0,
        "secrets_used": 0,
    }
    atomic_write_json(output / "summary.json", summary)
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consolidated", type=Path, required=True)
    parser.add_argument("--snapshot", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repository", default="Layr-Labs/hash-smash-reorg-records")
    parser.add_argument("--require-downloads", action="store_true")
    parser.add_argument("--v2-root", type=Path)
    args = parser.parse_args(argv)
    try:
        summary = build(args)
    except (RebindError, consolidate.BuildError, frozen.FrozenResultError, OSError, KeyError) as failure:
        print(f"error: {failure}", file=sys.stderr)
        return 2
    print(json.dumps({key: summary[key] for key in (
        "verification", "frozen_results", "basis", "deployable", "blocked_tracks")}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
