#!/usr/bin/env python3
"""Fail-closed lookup of organizer-frozen Pareto reorg results."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import Any
from urllib import error, parse, request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from verifier.io import atomic_write_json, canonical_json_bytes, load_json_bytes
from pareto.scoring import retained_evaluation_policies


RESULTS_ROOT = ROOT / "pareto/frozen-results"
REORG_POLICY_PATH = ROOT / "pareto/reorg-policies/hashsmash-gate-cap-v8-retained-v1.json"
RESULTS_VERSION = "hashsmash-frozen-pareto-results-v1"
RELEASE_VERSION = "hashsmash-records-release-v1"
RETAINED_VERSION = "yukon-retained-result-v1"
DEFAULT_API_BASE = "https://api.github.com"
TOKEN_ENV = "HASHSMASH_RECORDS_READ_TOKEN"
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_RECORD_BYTES = 50 * 1024 * 1024

_UUID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
    r"[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z"
)
_CANDIDATE_KEY = re.compile(r"(?:digest|archive):[0-9a-f]{64}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_ASSET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}\Z")
_METHODS = {"direct_a", "hybrid_a_c", "conservative_c", "null"}


class FrozenResultError(ValueError):
    """Trusted frozen-result input or retrieval failed validation."""


def _fail(path: str, message: str) -> None:
    raise FrozenResultError(f"{path}: {message}")


def _object(value: Any, path: str, fields: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(path, "must be an object")
    if set(value) != fields:
        missing = sorted(fields - set(value))
        extra = sorted(set(value) - fields)
        details = []
        if missing:
            details.append("missing " + ", ".join(missing))
        if extra:
            details.append("unknown " + ", ".join(extra))
        _fail(path, "; ".join(details))
    return value


def _string(value: Any, path: str, *, maximum: int = 1024) -> str:
    if not isinstance(value, str) or not value:
        _fail(path, "must be a nonempty string")
    if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        _fail(path, "must contain only Unicode scalar values")
    if len(value.encode("utf-16-le")) // 2 > maximum:
        _fail(path, f"must contain at most {maximum} UTF-16 code units")
    return value


def _uuid(value: Any, path: str) -> str:
    text = _string(value, path)
    if _UUID.fullmatch(text) is None:
        _fail(path, "must be a canonical lowercase UUID")
    return text


def _sha256(value: Any, path: str) -> str:
    text = _string(value, path, maximum=64)
    if _SHA256.fullmatch(text) is None:
        _fail(path, "must be a lowercase SHA-256 digest")
    return text


def _positive_integer(value: Any, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        _fail(path, "must be a positive integer")
    return value


def _nonnegative_integer(value: Any, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        _fail(path, "must be a nonnegative integer")
    return value


def _number(value: Any, path: str, *, minimum: float = 0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(path, "must be a number")
    try:
        result = float(value)
    except OverflowError:
        _fail(path, "must be finite")
    if not math.isfinite(result) or result < minimum:
        _fail(path, f"must be finite and at least {minimum}")
    return result


def _evidence(value: Any, path: str, *, validity: bool = False) -> dict[str, Any]:
    fields = {
        "result_id", "evaluation_id", "policy_version_id",
        "source_ref", "job_id", "commit_sha",
    }
    if validity:
        fields.add("valid")
    row = _object(value, path, fields)
    for name in ("result_id", "evaluation_id", "policy_version_id", "job_id"):
        _uuid(row[name], f"{path}.{name}")
    for name in ("source_ref", "commit_sha"):
        _string(row[name], f"{path}.{name}")
    if validity and type(row["valid"]) is not bool:
        _fail(f"{path}.valid", "must be a boolean")
    return row


def validate_descriptor(value: Any) -> dict[str, Any]:
    row = _object(value, "$.retained_result", {
        "version", "benchmark_id", "submission_id", "candidate_key",
        "packet_id", "score", "validity", "destination",
    })
    if row["version"] != RETAINED_VERSION:
        _fail("$.retained_result.version", f"must equal {RETAINED_VERSION}")
    for name in ("benchmark_id", "submission_id", "packet_id"):
        _uuid(row[name], f"$.retained_result.{name}")
    if not isinstance(row["candidate_key"], str) or _CANDIDATE_KEY.fullmatch(row["candidate_key"]) is None:
        _fail("$.retained_result.candidate_key", "must be digest:<sha256> or archive:<sha256>")
    _evidence(row["score"], "$.retained_result.score")
    _evidence(row["validity"], "$.retained_result.validity", validity=True)
    destination = _object(row["destination"], "$.retained_result.destination", {
        "job_id", "evaluation_id", "packet_id", "source_ref",
    })
    for name in ("job_id", "evaluation_id", "packet_id"):
        _uuid(destination[name], f"$.retained_result.destination.{name}")
    _string(destination["source_ref"], "$.retained_result.destination.source_ref")
    return row


def load_evaluation(raw: str | None = None) -> dict[str, Any]:
    if raw is None:
        raw = os.environ.get("YUKON_EVALUATION")
    if raw is None:
        raise FrozenResultError("YUKON_EVALUATION is required")
    value = load_json_bytes(raw.encode("utf-8"), "trusted YUKON_EVALUATION")
    if not isinstance(value, dict):
        _fail("$", "must be an object")
    fields = value.get("fields")
    if not isinstance(fields, dict) or set(fields) != {"scores", "validity"}:
        _fail("$.fields", "must contain exactly scores and validity")
    if any(type(item) is not bool for item in fields.values()) or not any(fields.values()):
        _fail("$.fields", "values must be booleans with at least one requested field")
    return value


def classify_evaluation(raw: str | None = None, *, family: str | None = None) -> bool:
    value = load_evaluation(raw)
    if "retained_result" not in value:
        return False
    if value["fields"] != {"scores": True, "validity": False}:
        _fail("$.fields", "a retained result requires scores=true and validity=false")
    if family is not None and value.get("policies") != retained_evaluation_policies(family):
        _fail("$.policies", "does not match the retained-result policy for this family")
    validate_descriptor(value["retained_result"])
    return True


def _asset(value: Any, path: str) -> dict[str, Any]:
    row = _object(value, path, {"id", "name", "sha256"})
    _positive_integer(row["id"], f"{path}.id")
    if not isinstance(row["name"], str) or _ASSET_NAME.fullmatch(row["name"]) is None:
        _fail(f"{path}.name", "must be a safe release asset name")
    _sha256(row["sha256"], f"{path}.sha256")
    return row


def _identity(value: Any, path: str) -> dict[str, Any]:
    row = _object(value, path, {
        "benchmark_id", "submission_id", "candidate_key", "packet_id",
        "score", "validity",
    })
    for name in ("benchmark_id", "submission_id", "packet_id"):
        _uuid(row[name], f"{path}.{name}")
    if not isinstance(row["candidate_key"], str) or _CANDIDATE_KEY.fullmatch(row["candidate_key"]) is None:
        _fail(f"{path}.candidate_key", "must be digest:<sha256> or archive:<sha256>")
    _evidence(row["score"], f"{path}.score")
    _evidence(row["validity"], f"{path}.validity", validity=True)
    return row


def _policy(value: Any, path: str) -> dict[str, Any]:
    row = _object(value, path, {
        "scoring_policy_id", "scoring_policy_sha256", "prompt_id", "prompt_sha256",
    })
    _string(row["scoring_policy_id"], f"{path}.scoring_policy_id")
    _sha256(row["scoring_policy_sha256"], f"{path}.scoring_policy_sha256")
    _string(row["prompt_id"], f"{path}.prompt_id")
    _sha256(row["prompt_sha256"], f"{path}.prompt_sha256")
    return row


def validate_results(value: Any, *, expected_track: str | None = None) -> dict[str, Any]:
    row = _object(value, "$", {
        "schema_version", "state", "track", "records_release", "entries",
    })
    if row["schema_version"] != RESULTS_VERSION:
        _fail("$.schema_version", f"must equal {RESULTS_VERSION}")
    if row["state"] not in {"draft", "frozen"}:
        _fail("$.state", "must equal draft or frozen")
    track = _string(row["track"], "$.track", maximum=32)
    if expected_track is not None and track != expected_track:
        _fail("$.track", f"must equal {expected_track}")
    release = row["records_release"]
    if release is not None:
        release = _object(release, "$.records_release", {
            "repository", "id", "tag", "manifest_asset",
        })
        if not isinstance(release["repository"], str) or _REPOSITORY.fullmatch(release["repository"]) is None:
            _fail("$.records_release.repository", "must be owner/repository")
        _positive_integer(release["id"], "$.records_release.id")
        _string(release["tag"], "$.records_release.tag", maximum=255)
        _asset(release["manifest_asset"], "$.records_release.manifest_asset")
    if not isinstance(row["entries"], list):
        _fail("$.entries", "must be an array")
    seen = set()
    for index, entry in enumerate(row["entries"]):
        path = f"$.entries[{index}]"
        item = _object(entry, path, {
            "identity", "method", "time_log2", "memory_log2_bytes",
            "score", "policy", "record_asset",
        })
        identity = _identity(item["identity"], f"{path}.identity")
        method = item["method"]
        if method not in _METHODS:
            _fail(f"{path}.method", "is unsupported")
        if method == "null":
            if item["time_log2"] is not None or item["score"] is not None:
                _fail(path, "null method requires null time_log2 and score")
        else:
            _number(item["time_log2"], f"{path}.time_log2")
            scores = item["score"]
            if not isinstance(scores, list) or len(scores) != 2:
                _fail(f"{path}.score", "must be a two-number Pareto tuple")
            _nonnegative_integer(scores[0], f"{path}.score[0]")
            _number(scores[1], f"{path}.score[1]")
        _number(item["memory_log2_bytes"], f"{path}.memory_log2_bytes")
        _policy(item["policy"], f"{path}.policy")
        _asset(item["record_asset"], f"{path}.record_asset")
        key = canonical_json_bytes(identity)
        if key in seen:
            _fail(f"{path}.identity", "duplicates another entry")
        seen.add(key)
    if row["state"] == "draft":
        if release is not None or row["entries"]:
            _fail("$", "draft files require null records_release and no entries")
    elif release is None or not row["entries"]:
        _fail("$", "frozen files require a records release and at least one entry")
    return row


def load_results(path: Path, *, expected_track: str | None = None) -> dict[str, Any]:
    raw = path.read_bytes()
    value = load_json_bytes(raw, str(path))
    validate_results(value, expected_track=expected_track)
    if raw != canonical_json_bytes(value):
        raise FrozenResultError(f"{path}: must use canonical JSON encoding")
    return value


def descriptor_identity(descriptor: dict[str, Any]) -> dict[str, Any]:
    return {
        name: descriptor[name]
        for name in ("benchmark_id", "submission_id", "candidate_key", "packet_id", "score", "validity")
    }


def select_entry(results: dict[str, Any], descriptor: dict[str, Any]) -> dict[str, Any]:
    wanted = canonical_json_bytes(descriptor_identity(descriptor))
    matches = [
        entry for entry in results["entries"]
        if canonical_json_bytes(entry["identity"]) == wanted
    ]
    if len(matches) != 1:
        raise FrozenResultError(
            f"retained descriptor matched {len(matches)} frozen entries; expected exactly one"
        )
    return matches[0]


def validate_policy_binding(entry: dict[str, Any]) -> None:
    path = REORG_POLICY_PATH
    policy = load_json_bytes(path.read_bytes(), str(path))
    live = policy.get("live_scoring") if isinstance(policy, dict) else None
    if not isinstance(live, dict):
        raise FrozenResultError("inactive reorg policy is malformed")
    expected = {
        "scoring_policy_id": live["scoring_policy"]["id"],
        "scoring_policy_sha256": live["scoring_policy"]["sha256"],
        "prompt_id": live["prompt"]["id"],
        "prompt_sha256": live["prompt"]["sha256"],
    }
    if entry["policy"] != expected:
        raise FrozenResultError("frozen entry does not match the pinned prompt and scoring policy")


class _SafeRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is None:
            return None
        old = parse.urlsplit(req.full_url)
        new = parse.urlsplit(newurl)
        if new.scheme != "https" and new.hostname not in {"127.0.0.1", "localhost"}:
            raise FrozenResultError("record asset redirect used an unsafe scheme")
        if (old.scheme, old.hostname, old.port) != (new.scheme, new.hostname, new.port):
            redirected.remove_header("Authorization")
        return redirected


def _opener():
    return request.build_opener(_SafeRedirect())


def _api_url(base: str, repository: str, suffix: str) -> str:
    if not base.startswith(("https://", "http://127.0.0.1:", "http://localhost:")):
        raise FrozenResultError("records API base must use HTTPS")
    quoted = "/".join(parse.quote(part, safe="") for part in repository.split("/"))
    return f"{base.rstrip('/')}/repos/{quoted}/{suffix.lstrip('/')}"


def _headers(token: str, *, asset: bool = False) -> dict[str, str]:
    return {
        "Accept": "application/octet-stream" if asset else "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": "hashsmash-frozen-result-v1",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _read_url(url: str, token: str, *, maximum: int, asset: bool = False) -> bytes:
    try:
        with _opener().open(request.Request(url, headers=_headers(token, asset=asset)), timeout=60) as response:
            declared = response.headers.get("Content-Length")
            if declared is not None and int(declared) > maximum:
                raise FrozenResultError("records response exceeds the configured size limit")
            chunks = []
            total = 0
            while True:
                chunk = response.read(min(1024 * 1024, maximum + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > maximum:
                    raise FrozenResultError("records response exceeds the configured size limit")
            return b"".join(chunks)
    except FrozenResultError:
        raise
    except (error.URLError, OSError, ValueError) as exc:
        raise FrozenResultError("private records fetch failed") from exc


def _release_metadata(release: dict[str, Any], token: str, api_base: str) -> dict[int, str]:
    url = _api_url(api_base, release["repository"], f"releases/{release['id']}")
    value = load_json_bytes(_read_url(url, token, maximum=MAX_MANIFEST_BYTES), "records release metadata")
    if not isinstance(value, dict) or value.get("id") != release["id"] or value.get("tag_name") != release["tag"]:
        raise FrozenResultError("records release identity mismatch")
    assets = value.get("assets")
    if not isinstance(assets, list):
        raise FrozenResultError("records release metadata has no asset list")
    found = {}
    for item in assets:
        if isinstance(item, dict) and isinstance(item.get("id"), int) and isinstance(item.get("name"), str):
            if item["id"] in found:
                raise FrozenResultError("records release contains duplicate asset identities")
            found[item["id"]] = item["name"]
    return found


def _download_asset(release: dict[str, Any], asset: dict[str, Any], token: str, api_base: str, maximum: int) -> bytes:
    url = _api_url(api_base, release["repository"], f"releases/assets/{asset['id']}")
    raw = _read_url(url, token, maximum=maximum, asset=True)
    if hashlib.sha256(raw).hexdigest() != asset["sha256"]:
        raise FrozenResultError(f"records asset {asset['name']} failed SHA-256 verification")
    return raw


def validate_release_manifest(
    value: Any, release: dict[str, Any], entry: dict[str, Any]
) -> None:
    manifest = _object(value, "$", {
        "schema_version", "repository", "release_id", "release_tag", "assets",
    })
    if manifest["schema_version"] != RELEASE_VERSION:
        _fail("$.schema_version", f"must equal {RELEASE_VERSION}")
    if (
        manifest["repository"] != release["repository"]
        or manifest["release_id"] != release["id"]
        or manifest["release_tag"] != release["tag"]
    ):
        raise FrozenResultError("records release manifest identity mismatch")
    if not isinstance(manifest["assets"], list):
        _fail("$.assets", "must be an array")
    matches = []
    seen = set()
    for index, value in enumerate(manifest["assets"]):
        path = f"$.assets[{index}]"
        item = _object(value, path, {"submission_id", "asset"})
        _uuid(item["submission_id"], f"{path}.submission_id")
        _asset(item["asset"], f"{path}.asset")
        if item["submission_id"] in seen:
            _fail(f"{path}.submission_id", "duplicates another release entry")
        seen.add(item["submission_id"])
        if item["submission_id"] == entry["identity"]["submission_id"]:
            matches.append(item)
    if len(matches) != 1 or matches[0]["asset"] != entry["record_asset"]:
        raise FrozenResultError("records release manifest does not bind the selected record asset")


def fetch_record(
    results: dict[str, Any],
    entry: dict[str, Any],
    *,
    token: str,
    api_base: str = DEFAULT_API_BASE,
) -> bytes:
    if results["state"] != "frozen":
        raise FrozenResultError("frozen lookup cannot use a draft results file")
    release = results["records_release"]
    assets = _release_metadata(release, token, api_base)
    expected = [release["manifest_asset"], entry["record_asset"]]
    for asset in expected:
        if assets.get(asset["id"]) != asset["name"]:
            raise FrozenResultError("records release asset identity mismatch")
    manifest_raw = _download_asset(
        release, release["manifest_asset"], token, api_base, MAX_MANIFEST_BYTES
    )
    manifest = load_json_bytes(manifest_raw, "records release manifest")
    if manifest_raw != canonical_json_bytes(manifest):
        raise FrozenResultError("records release manifest must use canonical JSON encoding")
    validate_release_manifest(manifest, release, entry)
    return _download_asset(
        release, entry["record_asset"], token, api_base, MAX_RECORD_BYTES
    )


def score_result(entry: dict[str, Any], descriptor: dict[str, Any]) -> dict[str, Any]:
    policy = entry["policy"]
    return {
        "scores": entry["score"],
        "derived_from": descriptor,
        "metrics": {
            "method": entry["method"],
            "timeLog2": entry["time_log2"],
            "memoryLog2Bytes": entry["memory_log2_bytes"],
            "scoringPolicyId": policy["scoring_policy_id"],
            "scoringPolicySha256": policy["scoring_policy_sha256"],
            "promptId": policy["prompt_id"],
            "promptSha256": policy["prompt_sha256"],
        },
    }


def execute_lookup(
    family: str,
    results_path: Path,
    record_destination: Path,
    *,
    token: str,
    api_base: str = DEFAULT_API_BASE,
) -> dict[str, Any]:
    evaluation = load_evaluation()
    if not classify_evaluation(os.environ.get("YUKON_EVALUATION"), family=family):
        raise FrozenResultError("retained lookup requires a descriptor-bearing evaluation")
    descriptor = validate_descriptor(evaluation["retained_result"])
    results = load_results(results_path, expected_track=family)
    entry = select_entry(results, descriptor)
    validate_policy_binding(entry)
    record = fetch_record(results, entry, token=token, api_base=api_base)
    if record_destination.exists():
        raise FrozenResultError("record destination already exists")
    record_destination.mkdir(parents=True)
    asset_name = entry["record_asset"]["name"]
    with tempfile.NamedTemporaryFile(dir=record_destination, delete=False) as temporary:
        temporary.write(record)
        temporary.flush()
        os.fsync(temporary.fileno())
        temporary_path = Path(temporary.name)
    shutil.move(temporary_path, record_destination / asset_name)
    result = score_result(entry, descriptor)
    atomic_write_json(ROOT / f"pareto/.yukon/scores/{family}.json", result)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    classify = subparsers.add_parser("classify")
    classify.add_argument("--family")
    classify.add_argument("--github-output", type=Path)
    validate = subparsers.add_parser("validate")
    validate.add_argument("path", type=Path)
    validate.add_argument("--family")
    lookup = subparsers.add_parser("lookup")
    lookup.add_argument("--family", required=True)
    lookup.add_argument("--results", type=Path)
    lookup.add_argument("--record-destination", type=Path, required=True)
    lookup.add_argument("--api-base-url", default=DEFAULT_API_BASE)
    args = parser.parse_args(argv)
    try:
        if args.command == "classify":
            retained = classify_evaluation(family=args.family)
            line = f"retained={'true' if retained else 'false'}\n"
            if args.github_output:
                with args.github_output.open("a", encoding="utf-8") as output:
                    output.write(line)
            else:
                print(line, end="")
            return 0
        if args.command == "validate":
            load_results(args.path, expected_track=args.family)
            return 0
        token = os.environ.get(TOKEN_ENV)
        if not token:
            raise FrozenResultError(f"{TOKEN_ENV} is required")
        execute_lookup(
            args.family,
            args.results or RESULTS_ROOT / f"{args.family}.json",
            args.record_destination,
            token=token,
            api_base=args.api_base_url,
        )
        return 0
    except (FrozenResultError, OSError) as exc:
        print(f"Frozen Pareto result failure: {exc}", file=os.sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
