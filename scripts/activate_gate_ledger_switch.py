#!/usr/bin/env python3
"""Build, check or apply the activated Pareto manifest for the gate-ledger switch.

Activation is exactly one change to pareto/benchmark.json. For each of SHA-256,
SHA3-256 and BLAKE3 it replaces `paretoPolicies.scoring` with the switch's
`activated_scoring` envelope, sets `runner.artifactArchive` to the frozen
record artifact and sets `runner.maxConcurrentWorkflows` to the per-track workflow cap.
Every other byte, including Poseidon, is unchanged.

  build   write pareto/activation/benchmark.json from the current manifest
  --check verify the committed activated manifest matches the current manifest
          (or is already the live manifest)
  apply   copy the checked activated manifest over pareto/benchmark.json
          (the reviewed `yukon-unsafe` activation change; see pareto/ACTIVATION.md)
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pareto import gate_ledger  # noqa: E402

MANIFEST = ROOT / "pareto/benchmark.json"
ACTIVATED = ROOT / "pareto/activation/benchmark.json"
ARCHIVE = {"names": ["reorg-judgment-record"]}
# Enables Yukon's within-track parallel replay dispatch (Yukon 671d5663) and stays as the
# per-track live-validation concurrency limit after the reorg.
MAX_CONCURRENT_WORKFLOWS = 8


def render(value: dict) -> str:
    return json.dumps(value, indent=2) + "\n"


def activated(manifest: dict) -> dict:
    scoring = gate_ledger.active_scoring_envelope()
    if gate_ledger.switch_policy()["activated_scoring"] != scoring:
        raise SystemExit("gate-ledger switch is stale: run scripts/pin_gate_ledger_switch.py")
    result = deepcopy(manifest)
    names = [track["name"] for track in result["tracks"]]
    if sorted(set(names) & set(gate_ledger.FAMILIES)) != sorted(gate_ledger.FAMILIES):
        raise SystemExit("manifest does not contain every gate-ledger family")
    for track in result["tracks"]:
        if track["name"] not in gate_ledger.FAMILIES:
            continue
        if track["paretoPolicies"]["scoring"] == scoring:
            raise SystemExit(f"{track['name']}: manifest is already activated")
        track["paretoPolicies"]["scoring"] = deepcopy(scoring)
        track["runner"]["artifactArchive"] = deepcopy(ARCHIVE)
        track["runner"]["maxConcurrentWorkflows"] = MAX_CONCURRENT_WORKFLOWS
    return result


def is_addressed_manifest(manifest: dict) -> bool:
    policies = {track["name"]: track.get("paretoPolicies") for track in manifest["tracks"]}
    return all(policies.get(family) == gate_ledger.addressed_evaluation_policies(family)
               for family in gate_ledger.FAMILIES)


def expected() -> str:
    return render(activated(json.loads(MANIFEST.read_text())))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", nargs="?", choices=["build", "apply"], default="build")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    if args.check:
        if ACTIVATED.is_file() and ACTIVATED.read_text() == MANIFEST.read_text():
            return 0  # Already applied: the live manifest is the reviewed activated form.
        if not ACTIVATED.is_file() or ACTIVATED.read_text() != expected():
            print("pareto/activation/benchmark.json is stale", file=sys.stderr)
            return 1
        return 0
    if is_addressed_manifest(json.loads(MANIFEST.read_text())):
        raise SystemExit("the v2 activation command cannot modify a v3 verifier manifest")
    if args.command == "apply":
        text = expected()
        if ACTIVATED.read_text() != text:
            print("pareto/activation/benchmark.json is stale; rebuild and review it first", file=sys.stderr)
            return 1
        MANIFEST.write_text(text)
        return 0
    ACTIVATED.parent.mkdir(exist_ok=True)
    ACTIVATED.write_text(expected())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
