#!/usr/bin/env python3
"""Build the retained-invalid inventory for the score-only reorg.

Offline and read-only: the input is a saved public-API submissions snapshot per track
(`subs-<benchmark>.json`, the `GET /api/benchmarks/:id/submissions` shape). No token,
Yukon request, participant execution or provider call is involved.

A track-scoped `submissionScope: "all"` reorg stages every non-cancelled, non-deleted
submission (Yukon `paretoReplaySelectionPredicate`). A submission whose current packet
is published gets a retained descriptor: AI-valid ones are in `pareto/frozen-results/`,
AI-invalid ones (`valid: false`, null scores) are listed in
`pareto/retained-invalid/<family>.json`. A `failed` submission has no published packet,
gets a descriptor-less job and takes the live path; it is not listed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from verifier.io import atomic_write_bytes, canonical_json_bytes, load_json_bytes  # noqa: E402

INVALID_VERSION = "hashsmash-retained-invalid-v1"
FAMILIES = ("sha256", "sha3-256", "blake3")


class BuildError(ValueError):
    """A snapshot row disagrees with the replay semantics the inventories encode."""


def require(condition, message):
    if not condition:
        raise BuildError(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def frozen_benchmark(family: str) -> str:
    results = load_json_bytes((ROOT / f"pareto/frozen-results/{family}.json").read_bytes(), family)
    ids = {entry["identity"]["benchmark_id"] for entry in results["entries"]}
    require(len(ids) == 1, f"{family}: frozen results span {len(ids)} benchmarks")
    return ids.pop()


def evidence(value: dict, *, valid=None) -> dict:
    """Public evidence fields mapped exactly as the 800 frozen identities were."""
    row = {
        "commit_sha": value["commitSha"], "evaluation_id": value["evaluatorId"],
        "job_id": value["jobId"], "policy_version_id": value["policyVersionId"],
        "result_id": value["resultId"], "source_ref": value["sourceRef"],
    }
    require(all(isinstance(item, str) and item for item in row.values()), "incomplete public evidence")
    if valid is not None:
        row["valid"] = valid
    return row


def invalid_entry(row: dict) -> dict:
    packet = row["evaluation"]
    validity, scores = packet["validity"], packet["scores"]
    require(validity["valid"] is False and scores["values"] is None,
            f"{row['id']}: rejected packet is not AI-invalid with null scores")
    require(packet.get("publishedAt") and packet.get("human") is None,
            f"{row['id']}: rejected packet is unpublished or carries a human decision")
    require(row["judgment"].get("valid") is False and row["judgment"].get("scores") is None,
            f"{row['id']}: judgment disagrees with the packet")
    return {
        "identity": {
            "benchmark_id": row["benchmarkId"],
            "candidate_key": packet["candidateKey"],
            "packet_id": packet["id"],
            "score": evidence(scores["evidence"]),
            "submission_id": row["id"],
            "validity": evidence(validity["evidence"], valid=False),
        },
        "original": {"scores": None, "status": "rejected", "validity_reason": validity["reason"]},
    }


def build(snapshot_dir: Path) -> dict[str, bytes]:
    files = {}
    for family in FAMILIES:
        benchmark = frozen_benchmark(family)
        path = snapshot_dir / f"subs-{benchmark}.json"
        raw = path.read_bytes()
        rows = load_json_bytes(raw, str(path))["submissions"]
        require(len({row["id"] for row in rows}) == len(rows), f"{family}: duplicate submissions")
        frozen = {entry["identity"]["submission_id"] for entry in
                  load_json_bytes((ROOT / f"pareto/frozen-results/{family}.json").read_bytes(), family)["entries"]}
        invalid = []
        for row in rows:
            require(row["benchmarkId"] == benchmark, f"{row['id']}: benchmark mismatch")
            status, packet = row["status"], row.get("evaluation")
            if status in {"cancelled", "failed"}:
                # Cancelled: not staged. Failed: no published packet, so no descriptor.
                require(packet is None, f"{row['id']}: {status} submission has a packet")
            elif status == "rejected" and packet is not None and packet["validity"]["valid"] is False:
                invalid.append(invalid_entry(row))
            else:
                require(status in {"review", "accepted", "rejected"} and packet is not None
                        and packet["validity"]["valid"] is True, f"{row['id']}: unexpected state {status}")
                # Every AI-valid published packet must already have its frozen entry.
                require(row["id"] in frozen, f"{row['id']}: AI-valid published packet has no frozen entry")
        overlap = {entry["identity"]["submission_id"] for entry in invalid} & frozen
        require(not overlap, f"{family}: invalid submissions also frozen: {sorted(overlap)}")
        source = {"snapshot": path.name, "snapshot_sha256": sha(raw)}
        invalid.sort(key=lambda entry: entry["identity"]["submission_id"])
        files[family] = canonical_json_bytes({
            "schema_version": INVALID_VERSION, "track": family, "benchmark_id": benchmark,
            "source": source, "entries": invalid})
    return files


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot-dir", type=Path, required=True)
    parser.add_argument("--check", action="store_true", help="compare with the committed files instead of writing")
    args = parser.parse_args(argv)
    try:
        files = build(args.snapshot_dir)
    except (BuildError, OSError, KeyError) as failure:
        print(f"error: {failure}", file=sys.stderr)
        return 2
    stale = []
    for family, data in files.items():
        path = ROOT / "pareto/retained-invalid" / f"{family}.json"
        if args.check:
            if not path.is_file() or path.read_bytes() != data:
                stale.append(str(path.relative_to(ROOT)))
        else:
            atomic_write_bytes(path, data)
        print(f"retained-invalid/{family}.json entries={len(json.loads(data)['entries'])} sha256={sha(data)}")
    if stale:
        print("stale: " + ", ".join(stale), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
