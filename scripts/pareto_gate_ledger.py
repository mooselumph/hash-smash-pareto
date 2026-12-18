"""Live gate-ledger stages for the Pareto pipeline (active only under the evaluator switch).

intake:     deterministic engine on gate-ledger.json (reject on any failure)
accounting: GPT-5.6 Sol on Bedrock accepts or rejects the ledger with findings
score:      the engine output on an accepted ledger
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from judge import gate_ledger_review as review  # noqa: E402
from judge.provider_adapter import JudgeInfraError, UrllibTransport  # noqa: E402
from scripts import gate_ledger_engine as engine  # noqa: E402
from verifier.errors import VerificationError  # noqa: E402
from verifier.intake import _number_proof, _read_regular_file, _scan_candidate, validate_candidate  # noqa: E402
from verifier.io import atomic_write_json, canonical_json_bytes, load_json_bytes, sha256_bytes  # noqa: E402

EVALUATION_FILE = "gate-ledger-evaluation.json"
ACCOUNTING_FILE = "gate-ledger-accounting.json"


def _files(candidate: Path, names) -> dict[str, bytes]:
    stats = _scan_candidate(candidate)
    return {name: _read_regular_file(candidate / name, stats[name], 1 << 20, name) for name in names}


def evaluate_candidate(paths) -> tuple[dict, dict, dict[str, bytes]]:
    """Re-validate the package and run the engine. Returns (intake, result, file bytes)."""
    intake = validate_candidate(paths.candidate, track=paths.track)
    if intake["submission_state"] != "ready":
        raise VerificationError("draft templates are not scored")
    ledger_row = intake.get("gate_ledger")
    if ledger_row is None:
        raise VerificationError("gate-ledger.json is required for a ready submission")
    sources = [row["path"] for row in intake["files"]
               if row["path"].startswith("experiments/") and row["path"] != "experiments/manifest.json"]
    try:
        contents = _files(paths.candidate, ["proof.md", ledger_row["path"], *sources])
    except KeyError as error:
        raise VerificationError("candidate files changed during intake") from error
    hashes = {row["path"]: row["sha256"] for row in intake["files"]}
    for name, data in contents.items():
        if sha256_bytes(data) != hashes[name]:
            raise VerificationError(f"{name} changed during intake")
    result = engine.evaluate_bytes(contents[ledger_row["path"]], contents["proof.md"],
                                   addressed_memory=paths.track.addressed_memory)
    engine.check_claim(result, intake["claim"], family=paths.track.family, rounds=paths.track.rounds)
    result["package_sha256"] = intake["package_sha256"]
    result["target_config_sha256"] = paths.track.config_sha256()
    return intake, result, contents


def intake_check(paths) -> dict:
    _, result, _ = evaluate_candidate(paths)
    atomic_write_json(paths.work / EVALUATION_FILE, result)
    return result


def build_evidence(paths) -> dict:
    intake, result, contents = evaluate_candidate(paths)
    stored = load_json_bytes((paths.work / EVALUATION_FILE).read_bytes(), EVALUATION_FILE)
    if stored != result:
        raise VerificationError("gate-ledger evaluation is stale: rerun intake")
    ledger = load_json_bytes(contents[intake["gate_ledger"]["path"]], "gate-ledger.json")
    sources = {name: data.decode("utf-8", errors="replace") for name, data in contents.items()
               if name.startswith("experiments/")}
    binding = {
        "package_sha256": intake["package_sha256"],
        "target_config_sha256": result["target_config_sha256"],
        "ledger_sha256": result["ledger_sha256"],
        "proof_sha256": result["proof_sha256"],
        "engine_result_sha256": engine.result_sha256(result),
    }
    return review.build_evidence(claim=intake["claim"], proof_numbered=_number_proof(contents["proof.md"])[0].decode("utf-8"),
                                 ledger=ledger, engine_result=result, source_texts=sources, binding=binding)


def run_accounting(paths, *, client=None) -> dict | None:
    """Return the accounting dossier, or None after recording an infrastructure failure."""
    output = paths.work / ACCOUNTING_FILE
    output.unlink(missing_ok=True)
    evidence = build_evidence(paths)
    try:
        if client is None:
            # HASHSMASH_JUDGE_PROVIDER selects bedrock or openai, as for the paired lanes.
            client = review.client_from_env(transport=UrllibTransport(follow_redirects=False))
        dossier = review.run_review(evidence, client)
    except (JudgeInfraError, ValueError) as error:
        print(json.dumps({"status": "judge_infra_failed", "stage": review.STAGE,
                          "reason": str(error)[:2000]}, sort_keys=True))
        return None
    dossier["evidence_sha256"] = sha256_bytes(canonical_json_bytes(evidence))
    atomic_write_json(output, dossier)
    print(json.dumps({"status": dossier["verdict"], "stage": review.STAGE}, sort_keys=True))
    return dossier


def accepted_result(paths) -> dict:
    """Engine result bound to an accepted accounting dossier for the exact current package."""
    evidence = build_evidence(paths)
    dossier = load_json_bytes((paths.work / ACCOUNTING_FILE).read_bytes(), ACCOUNTING_FILE)
    if (dossier.get("binding") != evidence["binding"]
            or dossier.get("evidence_sha256") != sha256_bytes(canonical_json_bytes(evidence))):
        raise VerificationError("accounting dossier does not bind this exact ledger and package")
    if dossier.get("verdict") != "accept" or dossier.get("review", {}).get("verdict") != "accept":
        raise VerificationError("gate ledger was not accepted by accounting verification")
    review.validate_review(dossier["review"], evidence)
    if review.host_cross_check(dossier["review"], evidence)[1]:
        raise VerificationError("accounting review extracted counts above the ledger")
    return {"engine": evidence["engine_result"], "dossier_sha256": sha256_bytes(canonical_json_bytes(dossier))}


def score_metrics(paths) -> dict:
    accepted = accepted_result(paths)
    result = accepted["engine"]
    return {
        "costModelId": "collision-gates-v3" if paths.track.addressed_memory else "collision-gates-v2",
        "timeUnit": engine.TIME_UNIT,
        "timeLog2": float(result["time_log2"]),
        "memoryLog2Bytes": float(result["memory_log2_bytes"]),
        "absoluteGateWorkBound": result["absolute_gate_work_bound"],
        "gateLedgerTimeLog2": result["time_log2"],
        "gateLedgerScore": result["normalized_time_memory_log2"],
        "gateLedgerSha256": result["ledger_sha256"],
        "gateLedgerEvaluationSha256": engine.result_sha256(result),
        "gateLedgerAccountingDossierSha256": accepted["dossier_sha256"],
        "gateLedgerPolicy": ("hashsmash-gate-ledger-scoring-v3" if paths.track.addressed_memory
                             else "hashsmash-gate-ledger-scoring-v2"),
        "inputPackageSha256": result["package_sha256"],
        "targetConfigSha256": result["target_config_sha256"],
    }
