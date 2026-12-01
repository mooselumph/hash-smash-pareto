"""The inactive and activated Pareto manifests, whichever form is checked in.

Activation replaces pareto/benchmark.json with pareto/activation/benchmark.json, so
after it the in-tree manifest is the activated form. These tests must pass in both
forms and still fail on a partially applied manifest.
"""

from copy import deepcopy
import json
from pathlib import Path

from pareto import gate_ledger as switch
from pareto.scoring import evaluation_policies
from scripts import activate_gate_ledger_switch as activation

ROOT = Path(__file__).resolve().parents[1]


def _deactivated(manifest: dict) -> dict:
    inactive = deepcopy(manifest)
    for track in inactive["tracks"]:
        if track["name"] in switch.FAMILIES:
            track["paretoPolicies"]["scoring"] = evaluation_policies(track["name"])["scoring"]
            track["runner"].pop("artifactArchive")
            track["runner"].pop("maxConcurrentWorkflows")
    return inactive


def is_activated() -> bool:
    """True only when the in-tree manifest is exactly the committed activated artifact."""
    return (ROOT / "pareto/benchmark.json").read_bytes() == (ROOT / "pareto/activation/benchmark.json").read_bytes()


def inactive_manifest() -> dict:
    """The inactive form: the in-tree manifest, or its exact reconstruction once activated.

    The reconstruction must re-activate to the in-tree bytes, so it is the manifest that
    `activate_gate_ledger_switch.py apply` replaced. Any other in-tree manifest, including
    a partially applied one, is returned unchanged for the inactive checks to reject.
    """
    current = json.loads((ROOT / "pareto/benchmark.json").read_text())
    if not is_activated():
        return current
    inactive = _deactivated(current)
    if activation.render(activation.activated(inactive)) != (ROOT / "pareto/benchmark.json").read_text():
        raise AssertionError("activated manifest does not re-activate from its inactive form")
    return inactive


def inactive_manifest_text() -> str:
    return activation.render(inactive_manifest()) if is_activated() else (ROOT / "pareto/benchmark.json").read_text()
