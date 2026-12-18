#!/usr/bin/env python3
"""Consolidate offline reorg tightening into final records and frozen results.

Deterministic and offline: no provider calls and no participant execution.
Every selected ledger is re-evaluated by the pinned d23bcbe8 engine, relabelled
for the neutral K cap and re-evaluated by engine v2, and every K floor is
re-derived from its rebuilt packet.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from decimal import Decimal
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pareto.scoring import retained_evaluation_policies
from scripts import conservative_reorg_engine as v1
from scripts import conservative_reorg_engine_v2 as v2
from scripts import frozen_pareto_results as frozen
from verifier.io import atomic_write_bytes, atomic_write_json, canonical_json_bytes


SCHEMA_FINAL = "hashsmash-offline-reorg-final-results-v1"
SCHEMA_BUNDLE = "hashsmash-offline-reorg-record-bundle-v1"
SCHEMA_RELABEL = "hashsmash-offline-reorg-relabel-proof-v1"
FROZEN_SCHEMA_PATH = ROOT / "schemas/frozen-pareto-results-v1.schema.json"
TRACKS = {"sha256": "SHA-256", "sha3-256": "SHA3-256", "blake3": "BLAKE3"}
TIGHTEN_DIRS = {
    "tighten-round1": 1,
    "tighten-round2": 2,
    "tighten-optB": 3,
    "tighten-optA-rest": 3,
    "tighten-sha3ext": 3,
}
VALID_FLOORS = "valid-floors-frontier-20261125-v3/valid-floors-v1.json"
CONSERVATIVE = "conservative-engine-20261125-v5"
INVENTORY = "evidence-inventory-20261124-v1/historical-corpus-inventory.json"
REBUILD = "full-evidence-rebuild-20261124-v2"
RESOLUTIONS = {
    group: f"flag-resolution-v1/{group}/resolutions.json"
    for group in ("SHA3", "BLAKE3", "GEN-SHA256-F0004", "GEN-SHA256-OTHER")
}
CORRECTED_FLOORS = {
    "f64f52bb-9487-410a-93c4-85ee0ba17864": "132.445824814651",
    "14f468b3-4d53-44a2-8fb1-87372dcbd67f": "132.535917630978",
}
ANCHOR_CORRECTIONS = {
    # tighten-round2/F0056 verdict: replace the accepted total by
    # floor(2896 * 2^123.90812) and absorb the difference in the K remainder.
    "decadbc2-9a7e-4c4c-8e07-a429807bacc3": {
        "old_total": "57790604610040501843589197405293104404161",
        "new_total": "57790890139955669084342218123608087936552",
        "score": "127.539870894228",
    },
}
VERDICT_SCORE_KEYS = (
    "score", "evaluated_score", "tightened_score", "verified_score", "reviewed_score",
)
TIE_BITS = Decimal("0.001")
METHOD_TO_FROZEN = {
    "tightened": "hybrid_a_c",
    "corrected_floor": "hybrid_a_c",
    "valid_floor/K_floor": "conservative_c",
    "valid_floor/corrected_ledger": "hybrid_a_c",
}
ZIP_TIME = (2026, 11, 29, 0, 0, 0)


class BuildError(ValueError):
    """A frozen input failed deterministic validation."""


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha(path: Path) -> str:
    return sha(path.read_bytes())


def read_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as failure:
        raise BuildError(f"{path}: invalid JSON ({failure})") from None


def canonical(value) -> bytes:
    return canonical_json_bytes(value)


def unique(rows, label):
    result = {}
    for row in rows:
        identity = row["submission_id"]
        if identity in result:
            raise BuildError(f"{label}: duplicate {identity}")
        result[identity] = row
    return result


def require(condition, message):
    if not condition:
        raise BuildError(message)


# --- JSON Schema subset validator (the constructs used by frozen-results v1) ---

def schema_validate(value, schema, root, path="$"):
    if "$ref" in schema:
        name = schema["$ref"].removeprefix("#/$defs/")
        return schema_validate(value, root["$defs"][name], root, path)
    if "oneOf" in schema:
        passing = 0
        for option in schema["oneOf"]:
            try:
                schema_validate(value, option, root, path)
                passing += 1
            except BuildError:
                pass
        require(passing == 1, f"{path}: oneOf matched {passing} options")
        return
    if "const" in schema:
        require(value == schema["const"], f"{path}: const mismatch")
    if "enum" in schema:
        require(value in schema["enum"], f"{path}: not in enum")
    kinds = schema.get("type")
    if kinds is not None:
        kinds = kinds if isinstance(kinds, list) else [kinds]
        checks = {
            "object": lambda item: isinstance(item, dict),
            "array": lambda item: isinstance(item, list),
            "string": lambda item: isinstance(item, str),
            "integer": lambda item: type(item) is int,
            "number": lambda item: type(item) in (int, float),
            "boolean": lambda item: type(item) is bool,
            "null": lambda item: item is None,
        }
        require(any(checks[kind](value) for kind in kinds), f"{path}: type mismatch")
    if isinstance(value, dict):
        for name in schema.get("required", []):
            require(name in value, f"{path}: missing {name}")
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(properties)
            require(not extra, f"{path}: unknown {sorted(extra)}")
        for name, item in value.items():
            if name in properties:
                schema_validate(item, properties[name], root, f"{path}.{name}")
    if isinstance(value, list):
        prefix = schema.get("prefixItems", [])
        for index, item in enumerate(value):
            if index < len(prefix):
                schema_validate(item, prefix[index], root, f"{path}[{index}]")
            elif schema.get("items") is False:
                raise BuildError(f"{path}: extra array item")
            elif isinstance(schema.get("items"), dict):
                schema_validate(item, schema["items"], root, f"{path}[{index}]")
        require(len(value) >= schema.get("minItems", 0), f"{path}: too few items")
        require(len(value) <= schema.get("maxItems", len(value)), f"{path}: too many items")
    if isinstance(value, str):
        require(len(value) >= schema.get("minLength", 0), f"{path}: too short")
        require(len(value) <= schema.get("maxLength", len(value)), f"{path}: too long")
        if "pattern" in schema:
            require(re.search(schema["pattern"], value) is not None, f"{path}: pattern mismatch")
    if type(value) in (int, float) and "minimum" in schema:
        require(value >= schema["minimum"], f"{path}: below minimum")


# --- input discovery -------------------------------------------------------

def discover_verdicts(storage: Path) -> dict[str, list[dict]]:
    """Map submission IDs to accepted verdict-bearing results, ranked by recency."""
    found = defaultdict(list)
    for directory, tier in TIGHTEN_DIRS.items():
        for verdict_path in sorted((storage / directory).rglob("*.verdict.json")):
            require("regression" not in verdict_path.parts,
                    f"{verdict_path}: verdict inside a regression copy")
            verdict = read_json(verdict_path)
            identity = verdict_path.name[:36]
            require(verdict.get("submission_id") == identity, f"{verdict_path}: identity mismatch")
            decision = verdict.get("verdict")
            require(decision in {"accept", "accept_with_correction"},
                    f"{verdict_path}: unsupported verdict {decision!r}")
            base = str(verdict_path)[: -len(".verdict.json")]
            split_fix = base.endswith(".split-fix")
            entry = {
                "submission_id": identity,
                "directory": directory,
                "tier": tier + (0.5 if split_fix else 0),
                "verdict_path": verdict_path,
                "verdict_md_path": Path(base + ".verdict.md"),
                "verdict": verdict,
                "decision": decision,
                "derivation_path": Path(base + ".derivation.md"),
            }
            if decision == "accept_with_correction":
                corrected = Path(base + ".corrected.ledger.json")
                if corrected.is_file():
                    entry.update(
                        kind="ledger", ledger_path=corrected,
                        stored_evaluation_path=Path(base + ".corrected.eval.json"),
                        correction="corrected_ledger_file",
                    )
                elif identity in ANCHOR_CORRECTIONS:
                    entry.update(
                        kind="ledger", ledger_path=Path(base + ".ledger.json"),
                        stored_evaluation_path=None,
                        correction="anchor_total_rebuilt_from_verdict",
                    )
                else:
                    raise BuildError(f"{verdict_path}: correction has no corrected ledger")
            elif Path(base + ".ledger.json").is_file():
                entry.update(
                    kind="ledger", ledger_path=Path(base + ".ledger.json"),
                    stored_evaluation_path=Path(base + ".evaluation.json"), correction=None,
                )
            elif verdict.get("subject") == "not_built_decision":
                entry.update(kind="floor_decision", ledger_path=None,
                             stored_evaluation_path=None, correction=None)
            else:
                raise BuildError(f"{verdict_path}: accepted verdict without a ledger")
            found[identity].append(entry)
    return found


def select_results(found: dict[str, list[dict]]):
    selected, conflicts = {}, []
    for identity, entries in sorted(found.items()):
        ranked = sorted(entries, key=lambda item: (-item["tier"], str(item["verdict_path"])))
        top = [item for item in ranked if item["tier"] == ranked[0]["tier"]]
        if len(top) > 1:
            raise BuildError(f"{identity}: {len(top)} accepted results share the newest tier")
        selected[identity] = {"chosen": ranked[0], "superseded": ranked[1:]}
    return selected, conflicts


def verdict_score(verdict: dict):
    values = [verdict[key] for key in VERDICT_SCORE_KEYS if isinstance(verdict.get(key), str)]
    checked = verdict.get("checked")
    if isinstance(checked, dict):
        values += [checked[key] for key in ("engine_score", "score") if isinstance(checked.get(key), str)]
    return sorted(set(values))


def correct_anchor_total(ledger: dict, correction: dict) -> dict:
    text = json.dumps(ledger)
    occurrences = text.count(f'"{correction["old_total"]}"')
    require(occurrences == 2, "anchor correction must replace the total and the K remainder minuend")
    result = json.loads(text.replace(f'"{correction["old_total"]}"', f'"{correction["new_total"]}"'))
    require(result["accepted_old_unit_total"] == {"op": "literal", "value": correction["new_total"]},
            "anchor correction did not reach the accepted total")
    return result


# --- evaluation ------------------------------------------------------------

def evaluate_both(ledger: dict, lines: list[str], floor_score: str):
    """Evaluate with v1, relabel, evaluate with v2; prove the relabelling is neutral."""
    original = v1.evaluate_ledger(ledger, lines, floor_score)
    relabelled, changes = v2.relabel_k_carriers(ledger)
    relabelled_evaluation = v2.evaluate_ledger(relabelled, lines, floor_score)
    require(v2.evaluate_ledger(ledger, lines, floor_score) == original,
            f"{ledger['submission_id']}: v2 changes an unrelabelled ledger")
    require(relabelled_evaluation == original,
            f"{ledger['submission_id']}: relabelling changed the evaluation")
    caps = v1.read_json(v1.CAPS_PATH)
    k_rows = 0
    k_gates = 0
    for before, after in zip(ledger["categories"], relabelled["categories"]):
        require(before["count"] == after["count"] and before["citations"] == after["citations"]
                and before["id"] == after["id"], "relabelling changed a count or citation")
        value_before = v1.resolve_cap(before["cap"], caps)
        value_after = v2.resolve_cap(after["cap"], caps)
        require(value_before == value_after, "relabelling changed a cap value")
        if after["cap"]["name"] == v2.K_NAME:
            k_rows += 1
            k_gates += v1.eval_expr(after["count"]) * value_after
    unchanged = {key: value for key, value in ledger.items() if key != "categories"}
    require(unchanged == {key: value for key, value in relabelled.items() if key != "categories"},
            "relabelling changed a non-category field")
    if changes:
        require(len(changes) == k_rows, "relabel row count mismatch")
        try:
            v1.evaluate_ledger(relabelled, lines, floor_score)
        except Exception:
            pass
        else:
            raise BuildError("pinned v1 unexpectedly accepted the neutral K label")
    proof = {
        "changes": changes,
        "k_row_count": k_rows,
        "k_priced_gates": str(k_gates),
        "random_word_rows": sum(change["from"] == "independent-uniform-random256" for change in changes),
        "arith_shift_rows": sum(change["from"] == "variable-arithmetic-right-shift256" for change in changes),
        "original_evaluation_sha256": sha(canonical(original)),
        "relabelled_evaluation_sha256": sha(canonical(relabelled_evaluation)),
        "counts_identical": True,
        "gate_total_identical": original["absolute_gate_work_bound"] == relabelled_evaluation["absolute_gate_work_bound"],
        "score_identical": original["score"] == relabelled_evaluation["score"],
    }
    return original, relabelled, relabelled_evaluation, proof


def implied_floor(evaluation: dict) -> str:
    value = Decimal(evaluation["score"]) + Decimal(evaluation["improvement_from_conservative_floor"])
    return format(value, f".{v1.SERIAL_DIGITS}f")


# --- main build ------------------------------------------------------------

class Inputs:
    def __init__(self, storage: Path):
        self.storage = storage
        self.paths = {
            "valid_floors": storage / VALID_FLOORS,
            "conservative_floors": storage / CONSERVATIVE / "conservative-floors.json",
            "risk_scan": storage / CONSERVATIVE / "accepted-unit-risk-scan.json",
            "families": storage / CONSERVATIVE / "families.json",
            "inventory": storage / INVENTORY,
            "rebuild_receipt": storage / REBUILD / "rebuild-receipt.json",
            **{f"resolutions:{group}": storage / path for group, path in RESOLUTIONS.items()},
        }
        self.valid = unique(read_json(self.paths["valid_floors"])["rows"], "valid floors")
        self.k_floors = unique(read_json(self.paths["conservative_floors"])["rows"], "K floors")
        self.risks = unique(read_json(self.paths["risk_scan"])["rows"], "risk scan")
        self.inventory = unique(read_json(self.paths["inventory"])["canonical_eligible_submissions"], "inventory")
        self.inventory_sha = file_sha(self.paths["inventory"])
        self.resolutions = {}
        for group in RESOLUTIONS:
            for row in read_json(self.paths[f"resolutions:{group}"]):
                require(row["submission_id"] not in self.resolutions, f"duplicate resolution {row['submission_id']}")
                self.resolutions[row["submission_id"]] = {"group": group, "row": row}
        identities = set(self.valid)
        require(len(identities) == 800, "valid floors must hold 800 submissions")
        for label, rows in (("K floors", self.k_floors), ("risk scan", self.risks), ("inventory", self.inventory)):
            require(set(rows) == identities, f"{label} does not cover the valid-floor identities")
        self.packets = {}

    def packet(self, row: dict):
        identity = row["submission_id"]
        if identity not in self.packets:
            path = self.storage / REBUILD / row["family"] / f"{identity}.json"
            raw = path.read_bytes()
            packet = json.loads(raw)
            self.packets[identity] = (path, sha(raw), packet, v1.proof_lines(packet))
        return self.packets[identity]


def proof_copies(storage: Path) -> dict[str, list[Path]]:
    result = defaultdict(list)
    for directory in TIGHTEN_DIRS:
        for path in sorted((storage / directory).rglob("*.proof.txt")):
            result[path.name.removesuffix(".proof.txt")].append(path)
    return result


def proof_txt_check(copies: list[Path], identity: str, lines: list[str]) -> dict:
    distinct = {file_sha(path) for path in copies}
    matches = all(path.read_text().splitlines() == lines for path in copies)
    require(matches, f"{identity}: a staged proof.txt differs from the rebuilt packet proof")
    return {"staged_copies": len(copies), "distinct_hashes": len(distinct), "all_match_rebuilt_packet": True}


def k_floor_check(inputs: Inputs, identity: str):
    row = inputs.inventory[identity]
    path, _, packet, _ = inputs.packet(row)
    derived = v1.floor_row(row, path, packet, inputs.inventory_sha)
    stored = inputs.k_floors[identity]
    for key in ("score", "time_log2", "absolute_gate_work_bound", "constants", "accepted_anchor"):
        require(derived[key] == stored[key], f"{identity}: K floor {key} does not re-derive")
    require(derived["score"] == inputs.valid[identity]["K_floor"], f"{identity}: valid-floor K floor mismatch")
    return derived


def build_record(inputs: Inputs, identity: str, choice, assessments, relabel_rows, superseded_rows):
    storage = inputs.storage
    floor = inputs.valid[identity]
    row = inputs.inventory[identity]
    packet_path, packet_sha, packet, lines = inputs.packet(row)
    require(floor["target_id"] == row["target_id"] and floor["rounds"] == row["rounds"]
            and floor["family"] == row["family"], f"{identity}: identity fields disagree")
    memory = Decimal(str(row["accepted_metrics"]["memory_log2_bytes"]))
    k_floor = k_floor_check(inputs, identity)
    files = {}  # bundle path -> bytes
    sources = {}  # bundle path -> source path
    notes = []
    verdict_hashes = []
    ledger_bytes = None
    evaluation = None
    stored_evaluation = None
    relabel = None

    def add_source(name: str, path: Path):
        files[name] = path.read_bytes()
        sources[name] = {"path": str(path), "sha256": sha(files[name])}

    applicable_floor = floor["valid_floor"]
    floor_kind = floor["floor_source"]["kind"]
    if identity in CORRECTED_FLOORS:
        applicable_floor = CORRECTED_FLOORS[identity]
    chosen = choice["chosen"] if choice else None
    if chosen is not None:
        for entry in [chosen, *choice["superseded"]]:
            prefix = "verdict" if entry is chosen else f"superseded/{entry['directory']}"
            add_source(f"{prefix}/verdict.json", entry["verdict_path"])
            if entry["verdict_md_path"].is_file():
                add_source(f"{prefix}/verdict.md", entry["verdict_md_path"])
            if entry is chosen:
                verdict_hashes.append(sha(files[f"{prefix}/verdict.json"]))

    if chosen is not None and chosen["kind"] == "ledger":
        method = "tightened"
        require(identity not in CORRECTED_FLOORS, f"{identity}: corrected floor and tightened ledger both present")
        ledger = read_json(chosen["ledger_path"])
        if chosen["correction"] == "anchor_total_rebuilt_from_verdict":
            correction = ANCHOR_CORRECTIONS[identity]
            original_bytes = chosen["ledger_path"].read_bytes()
            ledger = correct_anchor_total(ledger, correction)
            ledger_bytes = canonical(ledger)
            files["ledger.json"] = ledger_bytes
            sources["ledger.json"] = {"rebuilt_from": str(chosen["ledger_path"]),
                                      "rebuilt_from_sha256": sha(original_bytes),
                                      "sha256": sha(ledger_bytes)}
            add_source("uncorrected/ledger.json", chosen["ledger_path"])
            notes.append("Accepted total and K remainder minuend set to floor(2896*2^123.90812) per the verdict.")
        else:
            add_source("ledger.json", chosen["ledger_path"])
            ledger_bytes = files["ledger.json"]
        require(ledger["submission_id"] == identity and ledger["target_id"] == row["target_id"],
                f"{identity}: ledger identity mismatch")
        require(Decimal(ledger["memory_log2_bytes"]) == memory, f"{identity}: ledger memory mismatch")
        if chosen["stored_evaluation_path"] is not None:
            add_source("stored-evaluation.json", chosen["stored_evaluation_path"])
            stored_evaluation = json.loads(files["stored-evaluation.json"])
            floor_score = implied_floor(stored_evaluation)
        else:
            floor_score = applicable_floor
        evaluation, relabelled, relabelled_evaluation, relabel = evaluate_both(ledger, lines, floor_score)
        if stored_evaluation is not None:
            require(evaluation == stored_evaluation, f"{identity}: pinned engine re-evaluation mismatch")
        else:
            require(evaluation["score"] == ANCHOR_CORRECTIONS[identity]["score"],
                    f"{identity}: rebuilt correction does not reproduce the verdict value")
        if chosen["decision"] == "accept_with_correction":
            require(chosen["verdict"]["corrected_time_log2_if_any"] == evaluation["score"],
                    f"{identity}: corrected value differs from the verdict")
        else:
            declared = verdict_score(chosen["verdict"])
            if declared and declared != [evaluation["score"]]:
                notes.append(f"verdict declares score {declared}; engine score {evaluation['score']}")
                relabel_rows.setdefault("verdict_score_notes", []).append(
                    {"submission_id": identity, "declared": declared, "engine": evaluation["score"]})
        require(Decimal(evaluation["score"]) <= Decimal(applicable_floor),
                f"{identity}: tightened score exceeds the valid floor")
        add_source("derivation.md", chosen["derivation_path"])
        score, time_value = evaluation["score"], evaluation["time_log2"]
        ledger_sha = sha(ledger_bytes)
    elif identity in CORRECTED_FLOORS:
        method = "corrected_floor"
        assessment_path = assessments[identity]
        add_source("floor-assessment.json", assessment_path)
        assessment = json.loads(files["floor-assessment.json"])
        require(assessment["assessment"] == "claim_correct"
                and assessment["recommended_floor"] == CORRECTED_FLOORS[identity],
                f"{identity}: floor assessment does not recommend the configured floor")
        ledger = assessment["corrected_floor_ledger"]
        ledger_bytes = canonical(ledger)
        files["ledger.json"] = ledger_bytes
        sources["ledger.json"] = {"embedded_in": str(assessment_path), "sha256": sha(ledger_bytes)}
        evaluation, relabelled, relabelled_evaluation, relabel = evaluate_both(
            ledger, lines, assessment["previous_valid_floor_kept"])
        require(evaluation == assessment["corrected_floor_evaluation"],
                f"{identity}: corrected floor re-evaluation mismatch")
        require(evaluation["score"] == CORRECTED_FLOORS[identity], f"{identity}: corrected floor mismatch")
        require(assessment["previous_valid_floor_kept"] == floor["valid_floor"],
                f"{identity}: assessment replaces a different floor")
        score, time_value = evaluation["score"], evaluation["time_log2"]
        ledger_sha = sha(ledger_bytes)
        notes.append("The previously kept K floor was computed from an under-counting accepted time and is replaced.")
    else:
        method = "valid_floor"
        if floor_kind == "corrected_ledger":
            source = floor["floor_source"]
            ledger_path = Path(source["ledger_path"])
            add_source("ledger.json", ledger_path)
            require(sha(files["ledger.json"]) == source["ledger_sha256"], f"{identity}: floor ledger hash")
            ledger = json.loads(files["ledger.json"])
            stored_path = Path(str(ledger_path).removesuffix(".ledger.json") + ".evaluation.json")
            if stored_path.is_file():
                add_source("stored-evaluation.json", stored_path)
            evaluation, relabelled, relabelled_evaluation, relabel = evaluate_both(
                ledger, lines, implied_floor(source["re_evaluation"]))
            require(evaluation == source["re_evaluation"], f"{identity}: corrected-floor re-evaluation mismatch")
            require(evaluation["score"] == floor["valid_floor"], f"{identity}: corrected-floor score mismatch")
            score, time_value = evaluation["score"], evaluation["time_log2"]
            ledger_sha = sha(files["ledger.json"])
        else:
            require(floor["valid_floor"] == floor["K_floor"], f"{identity}: K floor is not the valid floor")
            score, time_value = k_floor["score"], k_floor["time_log2"]
            ledger_sha = None
        method_kind = f"valid_floor/{floor_kind}"
    if method != "valid_floor":
        method_kind = method
    penalty = max(Decimal(0), memory - Decimal(20))
    require(Decimal(score) == Decimal(v1.decimal_add(time_value, str(penalty))),
            f"{identity}: score is not time plus memory penalty")

    if relabel is not None:
        files["ledger.relabelled.json"] = canonical(relabelled)
        files["evaluation.json"] = canonical(evaluation)
        files["evaluation.relabelled.json"] = canonical(relabelled_evaluation)
        relabel_rows["rows"].append({
            "submission_id": identity, "method": method_kind,
            "ledger_sha256": ledger_sha,
            "relabelled_ledger_sha256": sha(files["ledger.relabelled.json"]),
            **relabel,
        })
    files["floor.json"] = canonical({"valid_floor_row": floor, "k_floor_rederived": k_floor})
    resolution = inputs.resolutions.get(identity)
    if resolution is not None:
        files["floor-resolution.json"] = canonical(resolution)
    if chosen is None or chosen["kind"] == "floor_decision" or method != "tightened":
        files["derivation.md"] = floor_derivation_note(identity, method_kind, floor, k_floor, score,
                                                       resolution, chosen, applicable_floor).encode()
    evaluation_sha = sha(files["evaluation.json"]) if "evaluation.json" in files else sha(
        canonical({"k_floor_rederived": k_floor}))
    if resolution is not None and not verdict_hashes:
        verdict_hashes.append(sha(canonical(resolution)))
    risk = inputs.risks[identity]
    record = {
        "submission_id": identity,
        "candidate_key": row["candidate_key"],
        "family": row["family"],
        "track": TRACKS[row["family"]],
        "target_id": row["target_id"],
        "rounds": row["rounds"],
        "family_id": floor["family_id"],
        "method": method,
        "method_detail": method_kind,
        "frozen_method": METHOD_TO_FROZEN[method_kind],
        "score": score,
        "time_log2": time_value,
        "memory_log2_bytes": format(memory, "f"),
        "pareto_tuple": [row["rounds"], score],
        "valid_floor": floor["valid_floor"],
        "applicable_floor": applicable_floor,
        "k_floor": floor["K_floor"],
        "improvement_from_applicable_floor": format(Decimal(applicable_floor) - Decimal(score), ".12f"),
        "ledger_sha256": ledger_sha,
        "evaluation_sha256": evaluation_sha,
        "verdict_sha256": verdict_hashes,
        "verdict": chosen["decision"] if chosen else None,
        "verdict_source": str(chosen["verdict_path"].relative_to(storage)) if chosen else None,
        "correction": chosen.get("correction") if chosen else None,
        "superseded_results": [
            {"verdict_source": str(entry["verdict_path"].relative_to(storage)),
             "score": superseded_score(entry)}
            for entry in (choice["superseded"] if choice else [])
        ],
        "floor_class": floor["resolution_class"],
        "flags": sorted({match["flag"] for match in risk["matches"]}),
        "flag_resolution_group": resolution["group"] if resolution else None,
        "rebuilt_evidence_sha256": packet_sha,
        "retained_result_predictable_original": row["retained_result_predictable_original"],
        "notes": notes,
    }
    for entry in record["superseded_results"]:
        superseded_rows.append({"submission_id": identity, "selected": record["verdict_source"],
                                "selected_score": score, **entry})
    return record, files, sources


def superseded_score(entry):
    path = entry.get("stored_evaluation_path")
    if path is not None and path.is_file():
        return read_json(path)["score"]
    return None


def floor_derivation_note(identity, method_kind, floor, k_floor, score, resolution, chosen, applicable):
    lines = [f"# Derivation note: {identity}", "", f"Method: {method_kind}. Score {score}.", ""]
    if method_kind == "valid_floor/K_floor":
        constants = k_floor["constants"]
        lines.append(
            "Conservative C floor: B = ceil(2^t * max(N, K*C)) with t = "
            f"{k_floor['accepted_anchor']['time_log2']}, N = {constants['N']}, K = 6375, "
            f"C = {constants['C']}; time = log2(B/D) with D = {constants['D']}, rounded up at 12 "
            "decimals; score adds max(0, memory_log2_bytes - 20)."
        )
    elif method_kind == "valid_floor/corrected_ledger":
        lines.append("Valid floor from the flag-resolution corrected ledger, re-evaluated by the pinned engine.")
    else:
        lines.append(f"Corrected floor {applicable} from the G3 floor assessment, re-evaluated by the pinned engine.")
    if resolution is not None:
        lines += ["", f"Flag resolution ({resolution['group']}), class {resolution['row'].get('class')}:",
                  "", resolution["row"].get("reason", "")]
    if chosen is not None and chosen["kind"] == "floor_decision":
        lines += ["", "Accepted not-built decision: " + chosen["verdict"].get("ruling", "")]
    return "\n".join(lines) + "\n"


def deterministic_zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(files):
            info = zipfile.ZipInfo(name, date_time=ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, files[name])
    return buffer.getvalue()


def round_ties(records: list[dict]) -> dict:
    by_round = defaultdict(list)
    for record in records:
        by_round[(record["family"], record["rounds"])].append(record)
    summary = {}
    for (family, rounds), members in sorted(by_round.items()):
        members.sort(key=lambda item: (Decimal(item["score"]), item["submission_id"]))
        leader = Decimal(members[0]["score"])
        tie = len(members) > 1 and Decimal(members[1]["score"]) - leader <= TIE_BITS
        for rank, record in enumerate(members, 1):
            record["round_rank"] = rank
            record["round_member_count"] = len(members)
            record["round_top_two_tie"] = tie
            record["within_tie_of_round_leader"] = Decimal(record["score"]) - leader <= TIE_BITS
        summary.setdefault(TRACKS[family], []).append({
            "rounds": rounds,
            "member_count": len(members),
            "top_two_tie": tie,
            "leaders": [
                {"submission_id": record["submission_id"], "score": record["score"],
                 "method": record["method"], "family_id": record["family_id"]}
                for record in members if record["within_tie_of_round_leader"]
            ],
            "runner_up_gap_bits": (
                format(Decimal(members[1]["score"]) - leader, ".12f") if len(members) > 1 else None
            ),
        })
    for rows in summary.values():
        rows.sort(key=lambda row: row["rounds"])
    return summary


def pareto_flags(records: list[dict]) -> None:
    for record in records:
        score = Decimal(record["score"])
        record["pareto_frontier"] = not any(
            other["family"] == record["family"] and other["submission_id"] != record["submission_id"]
            and other["rounds"] >= record["rounds"] and Decimal(other["score"]) <= score
            and (other["rounds"] > record["rounds"] or Decimal(other["score"]) < score)
            for other in records
        )


def frozen_identity(descriptor: dict) -> dict:
    def evidence(value, validity=False):
        row = {
            "result_id": value["result_id"], "evaluation_id": value["evaluation_id"],
            "policy_version_id": value["policy_version_id"], "source_ref": value["source_ref"],
            "job_id": value["job_id"], "commit_sha": value["commit"],
        }
        if validity:
            row["valid"] = value["valid"]
        return row
    return {
        "benchmark_id": descriptor["benchmark_id"],
        "submission_id": descriptor["submission_id"],
        "candidate_key": descriptor["candidate_key"],
        "packet_id": descriptor["packet_id"],
        "score": evidence(descriptor["score"]),
        "validity": evidence(descriptor["validity"], validity=True),
    }


def live_policy() -> dict:
    policy = read_json(frozen.REORG_POLICY_PATH)["live_scoring"]
    return {
        "scoring_policy_id": policy["scoring_policy"]["id"],
        "scoring_policy_sha256": policy["scoring_policy"]["sha256"],
        "prompt_id": policy["prompt"]["id"],
        "prompt_sha256": policy["prompt"]["sha256"],
    }


def build_frozen(records, bundles, repository, release_ids):
    policy = live_policy()
    results, manifests = {}, {}
    for family in TRACKS:
        members = sorted((record for record in records if record["family"] == family),
                         key=lambda record: record["submission_id"])
        release = {"repository": repository, "id": release_ids[family],
                   "tag": f"hashsmash-reorg-records-{family}-v1"}
        assets = []
        entries = []
        for index, record in enumerate(members, 2):
            asset = {"id": index, "name": f"{record['submission_id']}.zip",
                     "sha256": sha(bundles[record["submission_id"]])}
            assets.append({"submission_id": record["submission_id"], "asset": asset})
            entries.append({
                "identity": frozen_identity(record["retained_result_predictable_original"]),
                "method": record["frozen_method"],
                "time_log2": float(record["time_log2"]),
                "memory_log2_bytes": float(record["memory_log2_bytes"]),
                "score": [record["rounds"], float(record["score"])],
                "policy": policy,
                "record_asset": asset,
            })
            record["record_asset"] = asset
        manifest = {"schema_version": frozen.RELEASE_VERSION, "repository": repository,
                    "release_id": release["id"], "release_tag": release["tag"], "assets": assets}
        manifest_bytes = canonical(manifest)
        release["manifest_asset"] = {"id": 1, "name": "records-release-manifest.json",
                                     "sha256": sha(manifest_bytes)}
        results[family] = {"schema_version": frozen.RESULTS_VERSION, "state": "frozen",
                           "track": family, "records_release": release, "entries": entries}
        manifests[family] = manifest_bytes
    return results, manifests


class FakeReleases:
    """Local stand-in for the private records release API."""

    def __init__(self, results, manifests, bundles, token):
        self.routes = {}
        for family, value in results.items():
            release = value["records_release"]
            assets = [{"id": release["manifest_asset"]["id"], "name": release["manifest_asset"]["name"]}]
            self.routes[f"/releases/assets/{release['id']}-1"] = manifests[family]
            for entry in value["entries"]:
                asset = entry["record_asset"]
                assets.append({"id": asset["id"], "name": asset["name"]})
            self.routes[f"/releases/{release['id']}"] = json.dumps(
                {"id": release["id"], "tag_name": release["tag"], "assets": assets}).encode()
        self.bundles = bundles
        self.results = results
        self.token = token
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                if self.headers.get("Authorization") != f"Bearer {fixture.token}":
                    self.send_error(403)
                    return
                body = fixture.lookup(self.path)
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
        self.active_family = None

    def lookup(self, path):
        family = self.active_family
        value = self.results[family]
        release_id = value["records_release"]["id"]
        if path.endswith(f"/releases/{release_id}"):
            return self.routes[f"/releases/{release_id}"]
        match = re.search(r"/releases/assets/(\d+)$", path)
        if not match:
            return None
        asset_id = int(match.group(1))
        if asset_id == 1:
            return self.routes[f"/releases/assets/{release_id}-1"]
        for entry in value["entries"]:
            if entry["record_asset"]["id"] == asset_id:
                return self.bundles[entry["identity"]["submission_id"]]
        return None

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


def offline_lookups(results, manifests, bundles, records, results_dir: Path, sample_ids):
    token = "offline-fixture-token"
    fake = FakeReleases(results, manifests, bundles, token)
    by_id = {record["submission_id"]: record for record in records}
    outcomes = []
    try:
        with tempfile.TemporaryDirectory() as scratch:
            scratch_root = Path(scratch)
            for number, identity in enumerate(sample_ids):
                record = by_id[identity]
                family = record["family"]
                fake.active_family = family
                inventory_descriptor = record["retained_result_predictable_original"]
                descriptor = {
                    "version": frozen.RETAINED_VERSION,
                    **frozen_identity(inventory_descriptor),
                    "destination": {
                        "job_id": f"00000000-0000-4000-8000-{number:012d}",
                        "evaluation_id": f"00000000-0000-4000-9000-{number:012d}",
                        "packet_id": f"00000000-0000-4000-a000-{number:012d}",
                        "source_ref": f"offline-destination-{number}",
                    },
                }
                evaluation = {"policies": retained_evaluation_policies(family),
                              "fields": {"scores": True, "validity": False},
                              "retained_result": descriptor}
                destination = scratch_root / f"record-{number}"
                with patch.dict(os.environ, {"YUKON_EVALUATION": json.dumps(evaluation)}), \
                        patch.object(frozen, "ROOT", scratch_root):
                    result = frozen.execute_lookup(
                        family, results_dir / f"{family}.json", destination,
                        token=token, api_base=fake.api_base)
                downloaded = (destination / f"{identity}.zip").read_bytes()
                require(downloaded == bundles[identity], f"{identity}: lookup returned different bytes")
                require(result["scores"] == [record["rounds"], float(record["score"])],
                        f"{identity}: lookup score mismatch")
                require(result["derived_from"] == descriptor, f"{identity}: descriptor not echoed")
                with zipfile.ZipFile(io.BytesIO(downloaded)) as archive:
                    bundled = json.loads(archive.read("record.json"))
                require(bundled["record"]["score"] == record["score"], f"{identity}: bundle record mismatch")
                outcomes.append({"submission_id": identity, "track": record["track"],
                                 "method": record["method"], "scores": result["scores"],
                                 "record_sha256": sha(downloaded), "ok": True})
            # A descriptor with any identity field altered must not match.
            record = by_id[sample_ids[0]]
            fake.active_family = record["family"]
            altered = frozen_identity(record["retained_result_predictable_original"])
            altered["packet_id"] = "00000000-0000-4000-8000-ffffffffffff"
            try:
                frozen.select_entry(results[record["family"]], {**altered, "version": frozen.RETAINED_VERSION})
            except frozen.FrozenResultError:
                outcomes.append({"negative_check": "altered_packet_id_rejected", "ok": True})
            else:
                raise BuildError("altered descriptor matched a frozen entry")
    finally:
        fake.close()
    return outcomes


def sample_members(records):
    chosen = []
    for family in TRACKS:
        members = [record for record in records if record["family"] == family]
        picks = []
        leaders = sorted((record for record in members if record["round_rank"] == 1),
                         key=lambda record: record["rounds"])
        picks += [leaders[0], leaders[len(leaders) // 2], leaders[-1]]
        for method in ("tightened", "valid_floor", "corrected_floor"):
            pool = sorted((record for record in members if record["method"] == method),
                          key=lambda record: record["submission_id"])
            if pool:
                picks.append(pool[len(pool) // 2])
        for record in picks:
            if record["submission_id"] not in chosen:
                chosen.append(record["submission_id"])
    return chosen


def build(args) -> dict:
    storage = args.storage.resolve()
    output = args.output.resolve()
    require(v2.pinned_v1_sha256() == v2.PINNED_V1_SHA256, "engine v1 is not pinned d23bcbe8")
    pinned = storage / "flag-resolution-v1/GEN-SHA256-OTHER/pinned/scripts/conservative_reorg_engine.py"
    require(file_sha(pinned) == v2.PINNED_V1_SHA256, "staged pinned engine copy differs")
    inputs = Inputs(storage)
    found = discover_verdicts(storage)
    require(set(found) <= set(inputs.valid), "verdict for an unknown submission")
    selected, conflicts = select_results(found)
    assessments = {
        identity: next((storage / "tighten-sha3ext/G3").glob(f"{identity}.floor-assessment.json"))
        for identity in CORRECTED_FLOORS
    }
    require(len(list((storage / "tighten-sha3ext").rglob("*.floor-assessment.json"))) == len(CORRECTED_FLOORS),
            "unexpected floor assessments")

    records, bundles = [], {}
    relabel = {"rows": []}
    superseded_rows = []
    proof_checks = Counter()
    bundle_files = {}
    staged_proofs = proof_copies(storage)
    for identity in sorted(inputs.valid):
        row = inputs.inventory[identity]
        _, _, _, lines = inputs.packet(row)
        check = proof_txt_check(staged_proofs.get(identity, []), identity, lines)
        proof_checks["staged_proof_copies"] += check["staged_copies"]
        record, files, sources = build_record(
            inputs, identity, selected.get(identity), assessments, relabel, superseded_rows)
        records.append(record)
        bundle_files[identity] = (files, sources)
    ties = round_ties(records)
    pareto_flags(records)

    for record in records:
        files, sources = bundle_files[record["submission_id"]]
        provenance = {
            "rebuilt_evidence_sha256": record["rebuilt_evidence_sha256"],
            "rebuilt_evidence_path": str(storage / REBUILD / record["family"] / f"{record['submission_id']}.json"),
            "inputs": {name: {"path": str(path), "sha256": file_sha(path)} for name, path in inputs.paths.items()},
            "bundle_sources": sources,
            "engine_v1": {"commit": v2.PINNED_V1_COMMIT, "sha256": v2.PINNED_V1_SHA256},
            "engine_v2": {"version": v2.ENGINE_VERSION, "sha256": file_sha(Path(v2.__file__))},
            "consolidator_sha256": file_sha(Path(__file__)),
            "provider_calls": 0,
            "participant_code_executions": 0,
        }
        files["provenance.json"] = canonical(provenance)
        files["record.json"] = canonical({"schema_version": SCHEMA_BUNDLE, "record": record})
        bundles[record["submission_id"]] = deterministic_zip(files)

    results, manifests = build_frozen(records, bundles, args.records_repository,
                                      {"sha256": 1, "sha3-256": 2, "blake3": 3})
    schema = read_json(FROZEN_SCHEMA_PATH)
    output.mkdir(parents=False, exist_ok=False)
    results_dir = output / "frozen-results"
    for family, value in results.items():
        schema_validate(value, schema, schema)
        frozen.validate_results(value, expected_track=family)
        atomic_write_bytes(results_dir / f"{family}.json", canonical(value))
        frozen.load_results(results_dir / f"{family}.json", expected_track=family)
        atomic_write_bytes(output / "records-release" / family / "records-release-manifest.json",
                           manifests[family])
        for entry in value["entries"]:
            identity = entry["identity"]["submission_id"]
            atomic_write_bytes(output / "records-release" / family / f"{identity}.zip", bundles[identity])
    for family in TRACKS:
        for path in sorted((output / "records-release" / family).glob("*.zip")):
            require(file_sha(path) == sha(bundles[path.name[:36]]), "bundle write mismatch")

    samples = sample_members(records)
    lookups = offline_lookups(results, manifests, bundles, records, results_dir, samples)

    records.sort(key=lambda record: (record["track"], record["rounds"], Decimal(record["score"]),
                                     record["submission_id"]))
    counts = {
        "by_method": dict(sorted(Counter(record["method"] for record in records).items())),
        "by_method_detail": dict(sorted(Counter(record["method_detail"] for record in records).items())),
        "by_track_and_method": {
            track: dict(sorted(Counter(r["method"] for r in records if r["track"] == track).items()))
            for track in TRACKS.values()
        },
        "by_track": dict(sorted(Counter(record["track"] for record in records).items())),
    }
    relabel_doc = {
        "schema_version": SCHEMA_RELABEL,
        "engine_v2": v2.ENGINE_VERSION,
        "neutral_label": f"{v2.K_TABLE}/{v2.K_NAME}",
        "k_value": v2.k_max_old_primitive(),
        "statement": (
            "Rows priced at K = 6375 under the carrier names independent-uniform-random256 or "
            "variable-arithmetic-right-shift256 are relabelled old_word_ram_primitive_caps/"
            "k-max-old-primitive. Engine v2 runs the pinned d23bcbe8 evaluate_ledger code object "
            "with one added cap entry; for every ledger, v2 on the relabelled ledger equals v1 on "
            "the original exactly, and every count expression, citation and cap value is unchanged. "
            "The legacy table prices independent-uniform-random256 at 0 gates; the pinned engine "
            "and these ledgers price those rows at K, the largest old-primitive cap, so the "
            "accounting over-charges random-word work and remains a valid upper bound."
        ),
        "ledger_count": len(relabel["rows"]),
        "ledgers_with_relabelled_rows": sum(bool(row["changes"]) for row in relabel["rows"]),
        "relabelled_row_count": sum(row["k_row_count"] for row in relabel["rows"]),
        "random_word_carrier_rows": sum(row["random_word_rows"] for row in relabel["rows"]),
        "arith_shift_carrier_rows": sum(row["arith_shift_rows"] for row in relabel["rows"]),
        "all_identical": all(row["gate_total_identical"] and row["score_identical"]
                             for row in relabel["rows"]),
        "rows": relabel["rows"],
    }
    for row in relabel["rows"]:
        name = f"{row['submission_id']}.ledger.json"
        files, _ = bundle_files[row["submission_id"]]
        atomic_write_bytes(output / "relabelled-ledgers" / name, files["ledger.relabelled.json"])
    atomic_write_json(output / "relabel-proof-v1.json", relabel_doc)

    final = {
        "schema_version": SCHEMA_FINAL,
        "record_count": len(records),
        "counts": counts,
        "tie_threshold_bits": str(TIE_BITS),
        "per_round_frontier": ties,
        "records": records,
    }
    atomic_write_json(output / "final-results-v1.json", final)
    bundle_bytes = sum(len(value) for value in bundles.values())
    summary = {
        "schema_version": SCHEMA_FINAL + "-summary",
        "record_count": len(records),
        "counts": counts,
        "selected_verdict_results": sum(1 for value in selected.values() if value["chosen"]["kind"] == "ledger"),
        "floor_decision_verdicts": sum(1 for value in selected.values() if value["chosen"]["kind"] == "floor_decision"),
        "superseded_results": superseded_rows,
        "superseded_where_selected_is_higher": [
            row for row in superseded_rows
            if row["score"] is not None and Decimal(row["selected_score"]) > Decimal(row["score"])
        ],
        "same_tier_conflicts": conflicts,
        "verdicts_with_declared_score_checked": sum(
            bool(verdict_score(value["chosen"]["verdict"])) for value in selected.values()
            if value["chosen"]["kind"] == "ledger" and value["chosen"]["decision"] == "accept"
        ),
        "verdict_score_notes": relabel.get("verdict_score_notes", []),
        "staged_proof_copies_matching_rebuilt_packets": proof_checks["staged_proof_copies"],
        "relabel": {key: value for key, value in relabel_doc.items() if key != "rows"},
        "pareto_frontier": {
            track: [
                {"submission_id": r["submission_id"], "rounds": r["rounds"], "score": r["score"],
                 "method": r["method"]}
                for r in records if r["track"] == track and r["pareto_frontier"]
            ]
            for track in TRACKS.values()
        },
        "per_round_frontier": ties,
        "bundle_count": len(bundles),
        "bundle_total_bytes": bundle_bytes,
        "frozen_results": {
            family: {"path": str(results_dir / f"{family}.json"),
                     "sha256": file_sha(results_dir / f"{family}.json"),
                     "entry_count": len(results[family]["entries"]),
                     "manifest_sha256": sha(manifests[family])}
            for family in TRACKS
        },
        "records_release_placeholder": {
            "repository": args.records_repository,
            "release_ids": {"sha256": 1, "sha3-256": 2, "blake3": 3},
            "note": "Release and asset ids are staging placeholders; rebind after the private upload.",
        },
        "offline_lookups": lookups,
        "final_results_sha256": file_sha(output / "final-results-v1.json"),
        "relabel_proof_sha256": file_sha(output / "relabel-proof-v1.json"),
        "provider_calls": 0,
        "participant_code_executions": 0,
    }
    atomic_write_json(output / "summary.json", summary)
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--storage", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--records-repository", default="staging-placeholder/hashsmash-reorg-records")
    args = parser.parse_args(argv)
    try:
        summary = build(args)
    except (BuildError, frozen.FrozenResultError, v1.VerificationError, OSError, KeyError) as failure:
        print(f"error: {failure}", file=sys.stderr)
        return 2
    print(json.dumps({key: summary[key] for key in (
        "record_count", "counts", "bundle_total_bytes", "frozen_results", "final_results_sha256",
    )}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
