"""The single versioned evaluator switch for gate-ledger scoring and frozen reorg results.

Policy `hashsmash-gate-ledger-v1-retained-v1` stays inactive until the activated
manifest (pareto/activation/benchmark.json, see pareto/ACTIVATION.md) replaces
pareto/benchmark.json. Activation is one manifest change for SHA-256, SHA3-256 and
BLAKE3: it replaces `paretoPolicies.scoring` with the `hashsmash-gate-tm-v2`
envelope in `collision-gates-v2` units, marked with this policy and the retained
result contract. Under that exact envelope:

- descriptor-bearing reorg jobs use the frozen-result lookup;
- descriptor-less jobs (new submissions, baselines) use the live gate-ledger path.

The inactive manifest envelope keeps the base scoring in pareto/scoring.py and
pareto/targets.py unchanged. It supersedes the never activated
`hashsmash-gate-cap-v8-retained-v1` switch, whose file stays byte-for-byte.
"""
from copy import deepcopy
from dataclasses import fields
from functools import lru_cache
import json
import math
from collections.abc import Mapping
from pathlib import Path
import re

from pareto import targets
from pareto.scoring import RETAINED_RESULT_VERSION, SCORE_METRIC, objectives
from pareto.targets import FamilyTrack
from verifier.errors import VerificationError
from verifier.frontier_tracks import LaneTrack
from verifier.io import canonical_json_bytes, load_json_bytes, sha256_bytes

ROOT = Path(__file__).resolve().parents[1]
POLICY_ID = "hashsmash-gate-ledger-v1-retained-v1"
POLICY_PATH = ROOT / "pareto/reorg-policies" / f"{POLICY_ID}.json"
FAMILIES = ("sha256", "sha3-256", "blake3")
GATE_POLICY_ID = "hashsmash-gate-tm-v2"
GATE_POLICY_SHA256 = "47e05e270cdef704c30b9bc547c9a93b09914b6a0954aac69625f826bb6364a3"
GATE_POLICY_PATH = ROOT / "scoring-policies" / f"{GATE_POLICY_ID}.json"
GATE_MODEL_ID = "collision-gates-v2"
GATE_MODEL_PATH = ROOT / "cost-models" / f"{GATE_MODEL_ID}.json"
# The paired validity panel reviews schema-4 claims in collision-gates-v2 units.
VALIDITY_RUBRICS = {"common": "paired-common-v2.md", "lane_cost": "lane-cost-v2.md"}


def switch_policy():
    value = load_json_bytes(POLICY_PATH.read_bytes(), str(POLICY_PATH))
    if (not isinstance(value, dict) or value.get("policy_id") != POLICY_ID
            or value.get("schema_version") != "hashsmash-pareto-reorg-policy-v2"
            or value.get("families") != list(FAMILIES)):
        raise VerificationError("gate-ledger evaluator switch is malformed")
    return value


def pinned_files():
    """Every file the live gate-ledger path depends on, with its pinned SHA-256."""
    live = switch_policy()["live_scoring"]
    rows = [live[name] for name in ("scoring_policy", "ledger_schema", "engine", "engine_primitives",
                                    "operation_cap_policy", "claim_schema")]
    judge = live["judge"]
    rows += [judge[name] for name in ("module", "prompt", "review_schema", "output_contract", "strategy")]
    rows += [judge["adapters"][name] for name in sorted(judge["adapters"])]
    rows += [live["validity_rubrics"][stage] for stage in sorted(VALIDITY_RUBRICS)]
    return rows


def verify_pins():
    for row in pinned_files():
        if sha256_bytes((ROOT / row["path"]).read_bytes()) != row["sha256"]:
            raise VerificationError(f"gate-ledger evaluator switch pin mismatch: {row['path']}")


def validate_gate_policy(policy):
    fields_ = {
        "id", "version", "formula", "memoryFormulaId", "sourceCostModelId",
        "timeUnit", "memoryUnitBytes", "minimumMemoryUnits",
    }
    if not isinstance(policy, Mapping) or set(policy) != fields_:
        raise VerificationError("gate policy requires exactly the documented definition fields")
    if (not isinstance(policy["id"], str)
            or re.fullmatch(r"[a-z][a-z0-9-]{0,95}", policy["id"]) is None):
        raise VerificationError("gate policy id must be a lowercase identifier")
    if type(policy["version"]) is not int or policy["version"] != 2:
        raise VerificationError("unsupported gate policy version")
    if policy["formula"] != "timeLog2 + log2(memoryUnits)":
        raise VerificationError("unsupported gate policy formula")
    if policy["memoryFormulaId"] != "mib-floor-log2-v1":
        raise VerificationError("unsupported gate policy memory formula")
    if policy["sourceCostModelId"] != GATE_MODEL_ID:
        raise VerificationError("gate policy requires collision-gates-v2 resources")
    if policy["timeUnit"] != "canonical-complete-hash-equivalents":
        raise VerificationError("gate policy requires canonical complete-hash equivalents")
    if type(policy["memoryUnitBytes"]) is not int or policy["memoryUnitBytes"] != 1048576:
        raise VerificationError("gate policy requires the one-MiB memory unit")
    if type(policy["minimumMemoryUnits"]) is not int or policy["minimumMemoryUnits"] != 1:
        raise VerificationError("gate policy requires a one-unit memory floor")
    return dict(policy)


def gate_policy_definition():
    definition = validate_gate_policy(
        load_json_bytes(GATE_POLICY_PATH.read_bytes(), str(GATE_POLICY_PATH)))
    if (definition["id"] != GATE_POLICY_ID
            or sha256_bytes(canonical_json_bytes(definition)) != GATE_POLICY_SHA256):
        raise VerificationError("gate policy does not match its pinned ID and definition hash")
    return definition


def gate_scoring_metadata():
    return {"scoreMetric": SCORE_METRIC, "scoringPolicyId": GATE_POLICY_ID,
            "scoringPolicySha256": GATE_POLICY_SHA256}


def active_scoring_envelope():
    """The exact `paretoPolicies.scoring` value of the activated manifest."""
    definition = gate_policy_definition()
    return {
        "id": GATE_POLICY_ID,
        "definitionSha256": GATE_POLICY_SHA256,
        "scoreMetric": SCORE_METRIC,
        "sourceCostModelId": definition["sourceCostModelId"],
        "timeUnit": definition["timeUnit"],
        "memoryFormulaId": definition["memoryFormulaId"],
        "objectives": objectives(),
        "reorg_policy": POLICY_ID,
        "retained_result": RETAINED_RESULT_VERSION,
    }


def active_evaluation_policies(family):
    """The exact envelope Yukon transports once activated; only SHA-256, SHA3-256 and BLAKE3."""
    if family not in FAMILIES:
        raise VerificationError("the gate-ledger switch does not include this family")
    scoring = active_scoring_envelope()
    if switch_policy()["activated_scoring"] != scoring:
        raise VerificationError("gate-ledger switch activated envelope is stale")
    return {"scoring": scoring, "validity": {"id": "paired-lanes-v1", "lane": "exploratory"}}


def is_active(family, evaluation):
    """True only for the exact activated envelope."""
    return (evaluation is not None and family in FAMILIES
            and evaluation.get("policies") == active_evaluation_policies(family))


def normalized_score(metrics):
    """`hashsmash-gate-tm-v2`: timeLog2 + max(0, memoryLog2Bytes - 20) in gate units."""
    definition = gate_policy_definition()
    if not isinstance(metrics, Mapping):
        raise VerificationError("official score metrics must be an object")
    if metrics.get("costModelId") != definition["sourceCostModelId"]:
        raise VerificationError(f"official score metrics require {definition['sourceCostModelId']}")
    if metrics.get("timeUnit") != definition["timeUnit"]:
        raise VerificationError(f"official score metrics require {definition['timeUnit']}")
    values = []
    for name in ("timeLog2", "memoryLog2Bytes"):
        value = metrics.get(name)
        try:
            valid = type(value) in (int, float) and math.isfinite(value) and value >= 0
        except OverflowError:
            valid = False
        if not valid:
            raise VerificationError(f"official score metrics.{name} must be a finite nonnegative number")
        values.append(float(value))
    score = values[0] + max(0.0, values[1] - math.log2(definition["memoryUnitBytes"]))
    if not math.isfinite(score):
        raise VerificationError("normalized policy result must be finite")
    return score


def _gate_model():
    model = json.loads(GATE_MODEL_PATH.read_text())
    if model.get("id") != GATE_MODEL_ID:
        raise VerificationError("unexpected Pareto gate cost model")
    return model


@lru_cache(maxsize=None)
def reference_gate_cost(family, rounds):
    value = _gate_model().get("reference_gate_costs", {}).get(f"{family}-r{rounds}")
    if type(value) is not int or value < 1:
        raise VerificationError("selected target needs a positive reference gate cost")
    return value


class GateLedgerFamilyTrack(FamilyTrack):
    """Same target as FamilyTrack in collision-gates-v2 units; claim schema 4 with gate-ledger.json."""
    gate_ledger = True

    def reference_operation_cost(self, cost):
        return reference_gate_cost(self.family, self.rounds)

    def benchmark(self):
        result = LaneTrack.benchmark(self)
        model = _gate_model()
        workload = model.get("canonical_workloads", {}).get(self.family)
        gate_count = self.reference_operation_cost(model)
        if not isinstance(workload, dict) or not isinstance(workload.get("id"), str):
            raise VerificationError("invalid Pareto gate model or canonical workload")
        model["selected_reference"] = {
            "workloadId": workload["id"],
            "targetId": self.target_id,
            "gateCount": gate_count,
        }
        model["operation_weights"] = {
            "canonical_complete_hash": 1,
            "boolean_gate": 1 / gate_count,
        }
        result["cost_model"] = model
        verify_pins()
        files = sorted(self.challenge_root.glob("*.py")) + [
            ROOT / "scripts/pareto_pipeline.py",
            ROOT / "scripts/reference_gate_costs.py",
            GATE_MODEL_PATH,
            GATE_POLICY_PATH,
        ]
        result["scoring_policy"] = gate_policy_definition()
        result["pareto_adapter"] = {
            "id": "hashsmash-pareto-v1", "family": self.family,
            "objectives": objectives(), "policies": active_evaluation_policies(self.family),
            "sha256": sha256_bytes(canonical_json_bytes({
                str(path.relative_to(ROOT)): sha256_bytes(path.read_bytes()) for path in files
            })),
        }
        # The switch file pins every gate-ledger runtime byte, so its hash binds them all.
        result["gate_ledger_policy"] = {
            "evaluatorPolicy": POLICY_ID,
            "evaluatorPolicySha256": sha256_bytes(POLICY_PATH.read_bytes()),
            "claimSchemaVersion": 4,
            "ledgerPath": "gate-ledger.json",
        }
        return deepcopy(result)


def track_for(family, rounds):
    """The gate-ledger variant of pareto.targets.track_for (SHA-256, SHA3-256, BLAKE3)."""
    if family not in FAMILIES:
        raise VerificationError("gate-ledger scoring covers only SHA-256, SHA3-256 and BLAKE3")
    base = targets.track_for(family, rounds)
    return GateLedgerFamilyTrack(**{field.name: getattr(base, field.name) for field in fields(base)})
