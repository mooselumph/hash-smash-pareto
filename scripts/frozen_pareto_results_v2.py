#!/usr/bin/env python3
"""Frozen Pareto reorg lookup under the gate-ledger evaluator switch.

This reuses every v1 validator and the private-records fetch unchanged
(scripts/frozen_pareto_results.py stays byte-for-byte). Only the policy envelope
and the frozen-entry policy binding come from
pareto/reorg-policies/hashsmash-gate-ledger-v1-retained-v1.json.

An AI-invalid descriptor (`validity.valid: false`) must match exactly one entry of
the committed pareto/retained-invalid/<family>.json. It returns the unchanged null
score and a record built from that committed entry; nothing is fetched and no model
is called. Any other descriptor still needs exactly one frozen entry.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pareto.gate_ledger import FAMILIES, active_evaluation_policies, switch_policy, uses_addressed_memory  # noqa: E402
from scripts import frozen_pareto_results as v1  # noqa: E402
from verifier.io import atomic_write_bytes, atomic_write_json, canonical_json_bytes, load_json_bytes  # noqa: E402

FrozenResultError = v1.FrozenResultError
RESULTS_ROOT = v1.RESULTS_ROOT
TOKEN_ENV = v1.TOKEN_ENV
DEFAULT_API_BASE = v1.DEFAULT_API_BASE
INVALID_ROOT = ROOT / "pareto/retained-invalid"
INVALID_VERSION = "hashsmash-retained-invalid-v1"
INVALID_RECORD_VERSION = "hashsmash-retained-invalid-record-v1"
INVALID_METHOD = "retained_invalid"


def classify_evaluation(raw: str | None = None, *, family: str) -> bool:
    value = v1.load_evaluation(raw)
    if "retained_result" not in value:
        return False
    if value["fields"] != {"scores": True, "validity": False}:
        v1._fail("$.fields", "a retained result requires scores=true and validity=false")
    if value.get("policies") != active_evaluation_policies(family):
        v1._fail("$.policies", "does not match the gate-ledger evaluator switch for this family")
    v1.validate_descriptor(value["retained_result"])
    return True


def _canonical_file(path: Path, version: str, family: str) -> tuple[dict[str, Any], bytes]:
    raw = path.read_bytes()
    value = load_json_bytes(raw, str(path))
    v1._object(value, "$", {"schema_version", "track", "benchmark_id", "source", "entries"})
    if value["schema_version"] != version:
        v1._fail("$.schema_version", f"must equal {version}")
    if value["track"] != family:
        v1._fail("$.track", f"must equal {family}")
    v1._uuid(value["benchmark_id"], "$.benchmark_id")
    source = v1._object(value["source"], "$.source", {"snapshot", "snapshot_sha256"})
    v1._string(source["snapshot"], "$.source.snapshot")
    v1._sha256(source["snapshot_sha256"], "$.source.snapshot_sha256")
    if not isinstance(value["entries"], list):
        v1._fail("$.entries", "must be an array")
    if raw != canonical_json_bytes(value):
        raise FrozenResultError(f"{path}: must use canonical JSON encoding")
    return value, raw


def load_invalid_inventory(path: Path, *, family: str) -> tuple[dict[str, Any], bytes]:
    value, raw = _canonical_file(path, INVALID_VERSION, family)
    seen = set()
    for index, entry in enumerate(value["entries"]):
        where = f"$.entries[{index}]"
        v1._object(entry, where, {"identity", "original"})
        identity = v1._identity(entry["identity"], f"{where}.identity")
        if identity["benchmark_id"] != value["benchmark_id"] or identity["validity"]["valid"] is not False:
            v1._fail(f"{where}.identity", "must be an AI-invalid identity on this benchmark")
        original = v1._object(entry["original"], f"{where}.original", {"scores", "status", "validity_reason"})
        if original["scores"] is not None or original["status"] != "rejected":
            v1._fail(f"{where}.original", "must be a rejected packet with null scores")
        v1._string(original["validity_reason"], f"{where}.original.validity_reason", maximum=4000)
        key = identity["submission_id"]
        if key in seen:
            v1._fail(f"{where}.identity", "duplicates another submission")
        seen.add(key)
    return value, raw


def select_invalid_entry(inventory: dict[str, Any], descriptor: dict[str, Any]) -> dict[str, Any]:
    wanted = canonical_json_bytes(v1.descriptor_identity(descriptor))
    matches = [entry for entry in inventory["entries"] if canonical_json_bytes(entry["identity"]) == wanted]
    if len(matches) != 1:
        raise FrozenResultError(
            f"invalid retained descriptor matched {len(matches)} inventory entries; expected exactly one")
    return matches[0]


def invalid_record(family: str, inventory_raw: bytes, entry: dict[str, Any]) -> bytes:
    """Deterministic record bytes: canonical JSON of the committed entry and its inventory hash."""
    return canonical_json_bytes({
        "schema_version": INVALID_RECORD_VERSION, "track": family,
        "inventory": {"path": f"pareto/retained-invalid/{family}.json",
                      "sha256": hashlib.sha256(inventory_raw).hexdigest()},
        "entry": entry,
    })


def validate_policy_binding(entry: dict[str, Any]) -> None:
    frozen = switch_policy().get("frozen_result_scoring")
    if not isinstance(frozen, dict):
        raise FrozenResultError("evaluator switch omits the frozen-result binding")
    expected = {
        "scoring_policy_id": frozen["scoring_policy"]["id"],
        "scoring_policy_sha256": frozen["scoring_policy"]["sha256"],
        "prompt_id": frozen["prompt"]["id"],
        "prompt_sha256": frozen["prompt"]["sha256"],
    }
    if entry["policy"] != expected:
        raise FrozenResultError("frozen entry does not match the pinned prompt and scoring policy")


def execute_lookup(family: str, results_path: Path, record_destination: Path, *,
                   token: str | None, api_base: str = DEFAULT_API_BASE,
                   invalid_path: Path | None = None) -> dict[str, Any]:
    raw = os.environ.get("YUKON_EVALUATION")
    if not classify_evaluation(raw, family=family):
        raise FrozenResultError("retained lookup requires a descriptor-bearing evaluation")
    descriptor = v1.validate_descriptor(v1.load_evaluation(raw)["retained_result"])
    if descriptor["validity"]["valid"] is False:
        return execute_invalid_lookup(family, invalid_path or INVALID_ROOT / f"{family}.json",
                                      record_destination, descriptor)
    if not token:
        raise FrozenResultError(f"{TOKEN_ENV} is required")
    results = v1.load_results(results_path, expected_track=family)
    entry = v1.select_entry(results, descriptor)
    validate_policy_binding(entry)
    record = v1.fetch_record(results, entry, token=token, api_base=api_base)
    if record_destination.exists():
        raise FrozenResultError("record destination already exists")
    record_destination.mkdir(parents=True)
    with tempfile.NamedTemporaryFile(dir=record_destination, delete=False) as temporary:
        temporary.write(record)
        temporary.flush()
        os.fsync(temporary.fileno())
        temporary_path = Path(temporary.name)
    shutil.move(temporary_path, record_destination / entry["record_asset"]["name"])
    result = v1.score_result(entry, descriptor)
    atomic_write_json(ROOT / f"pareto/.yukon/scores/{family}.json", result)
    return result


def execute_invalid_lookup(family: str, inventory_path: Path, record_destination: Path,
                           descriptor: dict[str, Any]) -> dict[str, Any]:
    """The unchanged null score for a listed AI-invalid packet: no fetch, no token, no model."""
    inventory, raw = load_invalid_inventory(inventory_path, family=family)
    entry = select_invalid_entry(inventory, descriptor)
    record = invalid_record(family, raw, entry)
    if record_destination.exists():
        raise FrozenResultError("record destination already exists")
    record_destination.mkdir(parents=True)
    atomic_write_bytes(record_destination / f"{descriptor['submission_id']}.retained-invalid.json", record)
    result = {
        "scores": None,
        "derived_from": descriptor,
        "metrics": {
            "method": INVALID_METHOD,
            "inventorySha256": hashlib.sha256(raw).hexdigest(),
            "recordSha256": hashlib.sha256(record).hexdigest(),
        },
    }
    atomic_write_json(ROOT / f"pareto/.yukon/scores/{family}.json", result)
    return result


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    classify = sub.add_parser("classify")
    classify.add_argument("--family", required=True)
    classify.add_argument("--github-output", type=Path)
    lookup = sub.add_parser("lookup")
    lookup.add_argument("--family", required=True)
    lookup.add_argument("--results", type=Path)
    lookup.add_argument("--record-destination", type=Path, required=True)
    lookup.add_argument("--api-base-url", default=DEFAULT_API_BASE)
    args = parser.parse_args(argv)
    try:
        if args.command == "classify":
            retained = classify_evaluation(family=args.family)
            evaluation = v1.load_evaluation()
            invalid = retained and evaluation["retained_result"]["validity"]["valid"] is False
            gated = not retained and args.family in FAMILIES and (
                uses_addressed_memory(args.family, evaluation) and evaluation["fields"]["scores"]
                or evaluation.get("policies") == active_evaluation_policies(args.family)
            )
            # gate_ledger=true selects the accounting job; otherwise it is skipped entirely.
            # retained_invalid=true keeps the records token out of the retained job.
            line = (f"retained={'true' if retained else 'false'}\n"
                    f"retained_invalid={'true' if invalid else 'false'}\n"
                    f"gate_ledger={'true' if gated else 'false'}\n")
            if args.github_output:
                with args.github_output.open("a", encoding="utf-8") as output:
                    output.write(line)
            else:
                print(line, end="")
            return 0
        execute_lookup(args.family, args.results or RESULTS_ROOT / f"{args.family}.json",
                       args.record_destination, token=os.environ.get(TOKEN_ENV), api_base=args.api_base_url)
        return 0
    except (FrozenResultError, OSError, ValueError) as exc:
        print(f"Frozen Pareto result failure: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
