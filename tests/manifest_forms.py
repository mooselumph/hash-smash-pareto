"""The inactive and activated Pareto manifests, whichever form is checked in.

The current manifest can instead select the addressed-memory verifier. In that
case, derive the inactive fixture and compare its activation with the archived
v2 manifest.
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
    """The inactive form, reconstructed from a recognized gate-ledger manifest.

    The reconstruction must activate to the archived v2 bytes. Any other in-tree manifest, including
    a partially applied one, is returned unchanged for the inactive checks to reject.
    """
    current = json.loads((ROOT / "pareto/benchmark.json").read_text())
    archived = is_activated() or activation.is_addressed_manifest(current)
    if not archived:
        return current
    inactive = _deactivated(current)
    if activation.render(activation.activated(inactive)) != activation.ACTIVATED.read_text():
        raise AssertionError("activated manifest does not re-activate from its inactive form")
    return inactive


def inactive_manifest_text() -> str:
    return activation.render(inactive_manifest())
