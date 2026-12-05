#!/usr/bin/env python3
"""Pinned d23bcbe8 ledger evaluation with one neutral K-label cap entry.

Version 2 reuses the exact ``evaluate_ledger`` code object of the pinned
d23bcbe8 engine. Its only change is the cap resolver: it also accepts
``old_word_ram_primitive_caps/k-max-old-primitive`` with value
``gate_cap_per_covered_primitive`` (6375), which must equal the largest covered
old primitive cap. Every other cap identity resolves through the pinned
resolver unchanged.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import types

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import conservative_reorg_engine as v1
from verifier.errors import VerificationError
from verifier.io import sha256_bytes


ENGINE_VERSION = "hashsmash-conservative-reorg-engine-v2"
PINNED_V1_COMMIT = "d23bcbe8"
PINNED_V1_SHA256 = "f52ca9da1f29a9c5c3e973ecd5338063ba1c3d1c97d0087ae24f2c64364be7fb"
K_TABLE = "old_word_ram_primitive_caps"
K_NAME = "k-max-old-primitive"
K_CARRIER_NAMES = ("independent-uniform-random256", "variable-arithmetic-right-shift256")


def pinned_v1_sha256() -> str:
    return sha256_bytes(Path(v1.__file__).read_bytes())


def k_max_old_primitive() -> int:
    legacy = v1.read_json(v1.GATES_PATH)["legacy_conversions"][v1.LEGACY_CONVERSION_ID]
    value = legacy["gate_cap_per_covered_primitive"]
    largest = max(item["gate_cap"] for item in legacy["covered_primitives"])
    if type(value) is not int or value != largest:
        raise VerificationError("K is not the largest covered old primitive cap")
    return value


def resolve_cap(cap: dict, table: dict) -> int:
    if isinstance(cap, dict) and cap.get("table") == K_TABLE and cap.get("name") == K_NAME:
        if set(cap) != {"table", "name", "width", "value"}:
            raise VerificationError("invalid cap identity")
        if cap["width"] is not None:
            raise VerificationError("old word-RAM primitive caps require null width")
        expected = k_max_old_primitive()
        if cap["value"] != expected:
            raise VerificationError("cap name/width/value mismatch")
        return expected
    return v1.resolve_cap(cap, table)


evaluate_ledger = types.FunctionType(
    v1.evaluate_ledger.__code__,
    {**vars(v1), "resolve_cap": resolve_cap},
    "evaluate_ledger",
    v1.evaluate_ledger.__defaults__,
    v1.evaluate_ledger.__closure__,
)


def relabel_k_carriers(ledger: dict) -> tuple[dict, list[dict]]:
    """Return a copy whose 6375-valued old-primitive carrier rows use K_NAME."""
    result = json.loads(json.dumps(ledger))
    expected = k_max_old_primitive()
    changes = []
    for index, category in enumerate(result.get("categories", [])):
        cap = category.get("cap")
        if (
            isinstance(cap, dict)
            and cap.get("table") == K_TABLE
            and cap.get("name") in K_CARRIER_NAMES
        ):
            if cap.get("value") != expected:
                raise VerificationError(f"{category.get('id')}: K carrier is not priced at K")
            changes.append({"index": index, "id": category["id"], "from": cap["name"], "to": K_NAME})
            cap["name"] = K_NAME
    return result, changes


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", type=Path, required=True)
    parser.add_argument("--proof", type=Path, required=True)
    parser.add_argument("--floor-score", required=True)
    args = parser.parse_args(argv)
    try:
        if pinned_v1_sha256() != PINNED_V1_SHA256:
            raise VerificationError("conservative_reorg_engine.py is not pinned d23bcbe8")
        ledger = v1.read_json(args.ledger)
        lines = args.proof.read_text().splitlines()
        print(json.dumps(evaluate_ledger(ledger, lines, args.floor_score), indent=2, sort_keys=True))
        return 0
    except (OSError, KeyError, TypeError, ValueError, VerificationError) as failure:
        print(f"error: {failure}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
