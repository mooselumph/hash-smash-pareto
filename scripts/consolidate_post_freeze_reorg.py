#!/usr/bin/env python3
"""Add post-freeze submissions to the consolidated offline reorg results.

Deterministic and offline: no provider calls and no participant execution. The
published records of the original 800 submissions stay byte for byte. Each new
submission is built by the same `consolidate_offline_reorg.build_record` as the 800,
from its own supplement inputs:

- the public-inventory row and the evidence rebuilt from its candidate commit;
- its conservative K floor and accepted-unit risk scan, from the pinned d23bcbe8
  engine;
- flag resolutions, whose corrected-floor ledgers are re-evaluated here;
- accepted tightening verdicts and ledgers, which are re-evaluated by v1 and
  relabelled and re-evaluated by v2.

The output is a consolidated directory in the shape `rebind_frozen_reorg_results.py`
reads, plus `post-freeze-supplement.json`, which the rebind binds into the basis.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from decimal import Decimal
import json
from pathlib import Path
import shutil
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import conservative_reorg_engine as v1  # noqa: E402
from scripts import conservative_reorg_engine_v2 as v2  # noqa: E402
from scripts import consolidate_offline_reorg as consolidate  # noqa: E402
from scripts import frozen_pareto_results as frozen  # noqa: E402
from verifier.io import atomic_write_bytes, atomic_write_json  # noqa: E402

SCHEMA_SUPPLEMENT = "hashsmash-offline-reorg-post-freeze-supplement-v1"
SUPPLEMENT_NAME = "post-freeze-supplement.json"
# The consolidated base (organizer storage); see reorg/PROVENANCE.md.
BASE_FINAL_SHA256 = "fab2c78fef5259d43d0e0d280d2a36eea8a92f68e877e2b7ea7cf1bceaab1818"
BASE_RELABEL_SHA256 = "05f30b41fcc31c52ca67429b3b9c6eb90a0060df90aa3f2ab85cee50fc9e7f68"
INVENTORY = "post-freeze-inventory-v1.json"
REBUILD = "evidence-rebuild-v1"
CONSERVATIVE = "conservative-engine-v1"
FAMILY_MAP = "postfreeze/family-map.json"
RESOLUTIONS = "postfreeze/flag-resolution"
TIGHTEN = "postfreeze/tighten"
ARTIFACT_CHECK = "workflow-artifacts/artifact-check.json"
RESOLUTION_GROUPS = ("BLAKE3", "GEN-SHA256")
RESOLUTION_FIELDS = {"submission_id", "family_id", "class", "reason", "cited_lines",
                     "corrected_ledger_path_or_null", "corrected_score_or_null"}

require = consolidate.require
read_json = consolidate.read_json
file_sha = consolidate.file_sha
BuildError = consolidate.BuildError


def valid_floor_rows(supplement: Path, floors: dict, risks: dict, families: dict, resolutions: dict,
                     packet) -> dict:
    """The valid floor per submission, by the 800's rule: a U resolution's re-evaluated
    corrected ledger, otherwise the K floor. X fails; coverage must equal the flagged set."""
    flagged = {identity for identity, row in risks.items() if row["flagged"]}
    covered = {identity for identity, value in resolutions.items() if value["flagged"]}
    require(covered == flagged, f"flag resolution coverage mismatch: {sorted(flagged ^ covered)}")
    floors_sha = file_sha(supplement / CONSERVATIVE / "conservative-floors.json")
    rows = {}
    for identity, floor in sorted(floors.items()):
        resolution = resolutions.get(identity)
        resolution_class = resolution["row"]["class"] if resolution and resolution["flagged"] else "N"
        if resolution:
            require(resolution["row"]["family_id"] == families[identity], f"{identity}: resolution family mismatch")
            require(resolution["row"]["class"] != "X", f"{identity}: unresolved class X")
            if not resolution["flagged"]:
                # Unflagged safeguard checks: N, E or P keep K; a U is applied like a flagged one.
                resolution_class = "U" if resolution["row"]["class"] == "U" else "N"
        if resolution_class == "U":
            row = resolution["row"]
            ledger_path = Path(row["corrected_ledger_path_or_null"]).resolve()
            ledger_path.relative_to((supplement / RESOLUTIONS).resolve())
            require(ledger_path.name == f"{identity}.corrected-floor.ledger.json", f"{identity}: corrected ledger name")
            ledger = read_json(ledger_path)
            require(ledger["submission_id"] == identity, f"{identity}: corrected ledger identity")
            _, _, _, lines = packet(identity)
            evaluation = v1.evaluate_ledger(ledger, lines, floor["score"])
            require(evaluation["score"] == row["corrected_score_or_null"],
                    f"{identity}: stored corrected score differs from re-evaluation")
            require(Decimal(evaluation["score"]) >= Decimal(floor["score"]), f"{identity}: corrected below K floor")
            score = evaluation["score"]
            source = {"kind": "corrected_ledger", "ledger_path": str(ledger_path),
                      "ledger_sha256": file_sha(ledger_path), "resolution_path": str(resolution["path"]),
                      "resolution_sha256": file_sha(resolution["path"]), "re_evaluation": evaluation}
        else:
            if resolution:
                require(resolution["row"]["corrected_ledger_path_or_null"] is None
                        and resolution["row"]["corrected_score_or_null"] is None,
                        f"{identity}: non-U resolution carries a correction")
            score = floor["score"]
            source = {"kind": "K_floor", "conservative_floors_sha256": floors_sha}
            if resolution:
                source.update(resolution_path=str(resolution["path"]), resolution_sha256=file_sha(resolution["path"]))
        rows[identity] = {
            "submission_id": identity, "family": floor["family"], "family_id": families[identity],
            "target_id": floor["target_id"], "rounds": floor["rounds"], "resolution_class": resolution_class,
            "K_floor": floor["score"], "valid_floor": score, "floor_source": source,
            "pareto_tuple": [floor["rounds"], score],
        }
    return rows


def load_resolutions(supplement: Path) -> dict:
    result = {}
    for group in RESOLUTION_GROUPS:
        for name, flagged in (("resolutions.json", True), ("unflagged-checks.json", False)):
            path = supplement / RESOLUTIONS / group / name
            if not path.is_file():
                require(flagged is False, f"{path}: missing")
                continue
            for row in read_json(path):
                require(set(row) == RESOLUTION_FIELDS, f"{path}: invalid resolution fields")
                require(row["class"] in ({"E", "P", "U", "X"} if flagged else {"E", "P", "U", "N"}),
                        f"{path}: invalid class {row['class']}")
                require(row["submission_id"] not in result, f"duplicate resolution {row['submission_id']}")
                result[row["submission_id"]] = {"group": group, "row": row, "path": path, "flagged": flagged}
    return result


class SupplementInputs:
    """Duck-typed `consolidate.Inputs` for the post-freeze submissions."""

    def __init__(self, supplement: Path):
        self.storage = supplement
        self.paths = {
            "inventory": supplement / INVENTORY,
            "conservative_floors": supplement / CONSERVATIVE / "conservative-floors.json",
            "risk_scan": supplement / CONSERVATIVE / "accepted-unit-risk-scan.json",
            "family_map": supplement / FAMILY_MAP,
            "rebuild_receipt": supplement / REBUILD / "rebuild-receipt.json",
            "original_artifact_check": supplement / ARTIFACT_CHECK,
        }
        self.inventory = consolidate.unique(read_json(self.paths["inventory"])["canonical_eligible_submissions"],
                                            "inventory")
        self.inventory_sha = file_sha(self.paths["inventory"])
        self.k_floors = consolidate.unique(read_json(self.paths["conservative_floors"])["rows"], "K floors")
        self.risks = consolidate.unique(read_json(self.paths["risk_scan"])["rows"], "risk scan")
        families = read_json(self.paths["family_map"])["family_ids"]
        identities = set(self.inventory)
        for label, rows in (("K floors", self.k_floors), ("risk scan", self.risks), ("family map", families)):
            require(set(rows) == identities, f"{label} does not cover the supplement inventory")
        artifacts = read_json(self.paths["original_artifact_check"])
        require(set(artifacts) == identities and all(
            row["dossier_binding_verified"] and row["proof_equal"] and row["score_match"] for row in artifacts.values()),
            "original workflow dossiers do not all verify against the published identities")
        self.packets = {}
        resolutions = load_resolutions(supplement)
        for group in RESOLUTION_GROUPS:
            path = supplement / RESOLUTIONS / group / "resolutions.json"
            self.paths[f"resolutions:{group}"] = path
            unflagged = path.with_name("unflagged-checks.json")
            if unflagged.is_file():
                self.paths[f"unflagged_checks:{group}"] = unflagged
        self.resolutions = {identity: {"group": value["group"], "row": value["row"]}
                            for identity, value in resolutions.items()}
        self.valid = valid_floor_rows(supplement, self.k_floors, self.risks, families, resolutions,
                                      lambda identity: self.packet(self.inventory[identity]))

    def packet(self, row: dict):
        identity = row["submission_id"]
        if identity not in self.packets:
            path = self.storage / REBUILD / row["family"] / f"{identity}.json"
            raw = path.read_bytes()
            packet = json.loads(raw)
            self.packets[identity] = (path, consolidate.sha(raw), packet, v1.proof_lines(packet))
        return self.packets[identity]


def discover(supplement: Path, identities: set[str]):
    """Accepted verdicts as in the 800; rejected verdicts are recorded and never selected."""
    rejected = []
    for path in sorted((supplement / TIGHTEN).rglob("*.verdict.json")):
        verdict = read_json(path)
        require(path.name[:36] in identities and verdict.get("submission_id") == path.name[:36],
                f"{path}: unknown or mismatched submission")
        if verdict.get("verdict") == "reject":
            rejected.append({"submission_id": path.name[:36], "verdict_source": str(path.relative_to(supplement)),
                             "issues": verdict.get("issues", [])})
    with patch.object(consolidate, "TIGHTEN_DIRS", {TIGHTEN: 3}), \
            patch.object(consolidate, "read_json", _skip_rejected(read_json)):
        found = consolidate.discover_verdicts(supplement)
    selected, conflicts = consolidate.select_results(found)
    return selected, conflicts, rejected


def _skip_rejected(reader):
    """Let discovery see a rejected verdict as a marked entry, which build() then drops."""
    def read(path: Path):
        value = reader(path)
        if path.name.endswith(".verdict.json") and isinstance(value, dict) and value.get("verdict") == "reject":
            # Marked so build() drops it; a subject keeps discovery from requiring a ledger file.
            return {**value, "verdict": "accept", "subject": "not_built_decision", "_rejected": True}
        return value
    return read


def build(args) -> dict:
    base = args.base.resolve()
    supplement = args.supplement.resolve()
    storage = args.storage.resolve()
    output = args.output.resolve()
    require(v2.pinned_v1_sha256() == v2.PINNED_V1_SHA256, "engine v1 is not pinned d23bcbe8")
    pinned = storage / "flag-resolution-v1/GEN-SHA256-OTHER/pinned/scripts/conservative_reorg_engine.py"
    require(file_sha(pinned) == v2.PINNED_V1_SHA256, "staged pinned engine copy differs")
    require(file_sha(base / "final-results-v1.json") == BASE_FINAL_SHA256, "base final results differ from the frozen 800")
    require(file_sha(base / "relabel-proof-v1.json") == BASE_RELABEL_SHA256, "base relabel proof differs")
    base_final = read_json(base / "final-results-v1.json")
    base_relabel = read_json(base / "relabel-proof-v1.json")
    base_summary = read_json(base / "summary.json")

    inputs = SupplementInputs(supplement)
    identities = set(inputs.inventory)
    base_ids = {record["submission_id"] for record in base_final["records"]}
    require(len(base_ids) == 800 and not identities & base_ids, "supplement overlaps the frozen 800")
    selected, conflicts, rejected = discover(supplement, identities)
    for identity, choice in list(selected.items()):
        # A member with only rejected verdicts keeps its valid floor; a rejected verdict is never selected.
        entries = [choice["chosen"], *choice["superseded"]]
        kept = [entry for entry in entries if not entry["verdict"].get("_rejected")]
        if not kept:
            del selected[identity]
            continue
        require(not choice["chosen"]["verdict"].get("_rejected"),
                f"{identity}: a rejected verdict outranks an accepted one")
        selected[identity] = {"chosen": kept[0], "superseded": kept[1:]}

    staged = defaultdict(list)
    for path in sorted((supplement / TIGHTEN).rglob("*.proof.txt")):
        staged[path.name.removesuffix(".proof.txt")].append(path)
    relabel = {"rows": []}
    superseded_rows = []
    records, bundle_files = [], {}
    for identity in sorted(identities):
        row = inputs.inventory[identity]
        _, _, _, lines = inputs.packet(row)
        consolidate.proof_txt_check(staged.get(identity, []), identity, lines)
        record, files, sources = consolidate.build_record(
            inputs, identity, selected.get(identity), {}, relabel, superseded_rows)
        record["post_freeze"] = True
        records.append(record)
        bundle_files[identity] = (files, sources)

    # Ranks and frontier flags across all 833; the published 800 bundles keep their as-built records.
    combined = [json.loads(json.dumps(record)) for record in base_final["records"]] + records
    for record in combined:
        record.pop("record_asset", None)
    ties = consolidate.round_ties(combined)
    consolidate.pareto_flags(combined)
    new_by_id = {record["submission_id"]: record for record in combined if record["submission_id"] in identities}

    artifacts = read_json(inputs.paths["original_artifact_check"])
    bundles = {}
    for identity in sorted(identities):
        record = new_by_id[identity]
        files, sources = bundle_files[identity]
        provenance = {
            "rebuilt_evidence_sha256": record["rebuilt_evidence_sha256"],
            "rebuilt_evidence_path": str(supplement / REBUILD / record["family"] / f"{identity}.json"),
            "original_workflow_dossier": artifacts[identity],
            "inputs": {name: {"path": str(path), "sha256": file_sha(path)} for name, path in inputs.paths.items()},
            "bundle_sources": sources,
            "engine_v1": {"commit": v2.PINNED_V1_COMMIT, "sha256": v2.PINNED_V1_SHA256},
            "engine_v2": {"version": v2.ENGINE_VERSION, "sha256": file_sha(Path(v2.__file__))},
            "consolidator_sha256": file_sha(Path(consolidate.__file__)),
            "post_freeze_consolidator_sha256": file_sha(Path(__file__)),
            "provider_calls": 0,
            "participant_code_executions": 0,
        }
        files["provenance.json"] = consolidate.canonical(provenance)
        files["record.json"] = consolidate.canonical({"schema_version": consolidate.SCHEMA_BUNDLE, "record": record})
        bundles[identity] = consolidate.deterministic_zip(files)

    # Staged frozen files over all 833, with the same placeholder release identities as the base.
    for family in consolidate.TRACKS:
        for path in (base / "records-release" / family).glob("*.zip"):
            bundles[path.name[:36]] = path.read_bytes()
    require(len(bundles) == 833, "bundle count is not 833")
    results, manifests = consolidate.build_frozen(combined, bundles, args.records_repository,
                                                  {"sha256": 1, "sha3-256": 2, "blake3": 3})
    for family in consolidate.TRACKS:
        old = {entry["identity"]["submission_id"]: entry
               for entry in read_json(base / "frozen-results" / f"{family}.json")["entries"]}
        for entry in results[family]["entries"]:
            previous = old.get(entry["identity"]["submission_id"])
            if previous is not None:
                strip = lambda value: {**value, "record_asset": {**value["record_asset"], "id": 0}}  # noqa: E731
                require(strip(previous) == strip(entry), f"{entry['identity']['submission_id']}: base entry changed")
    schema = read_json(consolidate.FROZEN_SCHEMA_PATH)
    output.mkdir(parents=False, exist_ok=False)
    for family, value in results.items():
        consolidate.schema_validate(value, schema, schema)
        frozen.validate_results(value, expected_track=family)
        atomic_write_bytes(output / "frozen-results" / f"{family}.json", consolidate.canonical(value))
        directory = output / "records-release" / family
        atomic_write_bytes(directory / "records-release-manifest.json", manifests[family])
        for entry in value["entries"]:
            identity = entry["identity"]["submission_id"]
            if identity in identities:
                atomic_write_bytes(directory / f"{identity}.zip", bundles[identity])
            else:
                shutil.copyfile(base / "records-release" / family / f"{identity}.zip", directory / f"{identity}.zip")
            require(file_sha(directory / f"{identity}.zip") == consolidate.sha(bundles[identity]), "bundle write mismatch")

    samples = [row["submission_id"] for row in base_summary["offline_lookups"] if "submission_id" in row]
    for family in ("sha256", "blake3", "sha3-256"):
        members = sorted((record for record in records if record["family"] == family),
                         key=lambda record: (Decimal(record["score"]), record["submission_id"]))
        samples += [record["submission_id"] for record in members[:1] + members[-1:]
                    if record["submission_id"] not in samples]
    lookups = consolidate.offline_lookups(results, manifests, bundles, combined, output / "frozen-results", samples)

    combined.sort(key=lambda record: (record["track"], record["rounds"], Decimal(record["score"]),
                                      record["submission_id"]))
    counts = {
        "by_method": dict(sorted(Counter(record["method"] for record in combined).items())),
        "by_method_detail": dict(sorted(Counter(record["method_detail"] for record in combined).items())),
        "by_track_and_method": {
            track: dict(sorted(Counter(r["method"] for r in combined if r["track"] == track).items()))
            for track in consolidate.TRACKS.values()
        },
        "by_track": dict(sorted(Counter(record["track"] for record in combined).items())),
    }
    relabel_rows = base_relabel["rows"] + relabel["rows"]
    relabel_doc = {**base_relabel,
                   "ledger_count": len(relabel_rows),
                   "ledgers_with_relabelled_rows": sum(bool(row["changes"]) for row in relabel_rows),
                   "relabelled_row_count": sum(row["k_row_count"] for row in relabel_rows),
                   "random_word_carrier_rows": sum(row["random_word_rows"] for row in relabel_rows),
                   "arith_shift_carrier_rows": sum(row["arith_shift_rows"] for row in relabel_rows),
                   "all_identical": all(row["gate_total_identical"] and row["score_identical"] for row in relabel_rows),
                   "rows": relabel_rows}
    for row in relabel["rows"]:
        files, _ = bundle_files[row["submission_id"]]
        atomic_write_bytes(output / "relabelled-ledgers" / f"{row['submission_id']}.ledger.json",
                           files["ledger.relabelled.json"])
    atomic_write_json(output / "relabel-proof-v1.json", relabel_doc)
    final = {"schema_version": consolidate.SCHEMA_FINAL, "record_count": len(combined), "counts": counts,
             "tie_threshold_bits": str(consolidate.TIE_BITS), "per_round_frontier": ties, "records": combined}
    atomic_write_json(output / "final-results-v1.json", final)
    supplement_doc = {
        "schema_version": SCHEMA_SUPPLEMENT,
        "statement": ("The 800 frozen records and their published bundles are unchanged. These records were "
                      "added by the same build_record, from post-freeze supplement inputs."),
        "base": {"final_results_sha256": BASE_FINAL_SHA256, "relabel_proof_sha256": BASE_RELABEL_SHA256},
        "consolidator": {"path": "scripts/consolidate_post_freeze_reorg.py", "sha256": file_sha(Path(__file__))},
        "inputs": {name: {"path": str(path), "sha256": file_sha(path)} for name, path in inputs.paths.items()},
        "submission_ids": sorted(identities),
        "rejected_verdicts": rejected,
        "bundle_sha256": {identity: consolidate.sha(bundles[identity]) for identity in sorted(identities)},
    }
    atomic_write_json(output / SUPPLEMENT_NAME, supplement_doc)
    summary = {
        "schema_version": consolidate.SCHEMA_FINAL + "-summary",
        "record_count": len(combined),
        "post_freeze_record_count": len(records),
        "counts": counts,
        "post_freeze_counts": {
            track: dict(sorted(Counter(r["method_detail"] for r in records if r["track"] == track).items()))
            for track in sorted({r["track"] for r in records})},
        "selected_verdict_results": sum(1 for value in selected.values() if value["chosen"]["kind"] == "ledger"),
        "rejected_verdicts": rejected,
        "superseded_results": superseded_rows,
        "same_tier_conflicts": conflicts,
        "verdict_score_notes": relabel.get("verdict_score_notes", []),
        "pareto_frontier": {
            track: [{"submission_id": r["submission_id"], "rounds": r["rounds"], "score": r["score"],
                     "method": r["method"], "post_freeze": r.get("post_freeze", False)}
                    for r in combined if r["track"] == track and r["pareto_frontier"]]
            for track in consolidate.TRACKS.values()
        },
        "per_round_frontier": ties,
        "post_freeze_bundle_bytes": sum(len(bundles[identity]) for identity in identities),
        "frozen_results": {
            family: {"path": str(output / "frozen-results" / f"{family}.json"),
                     "sha256": file_sha(output / "frozen-results" / f"{family}.json"),
                     "entry_count": len(results[family]["entries"]),
                     "manifest_sha256": consolidate.sha(manifests[family])}
            for family in consolidate.TRACKS
        },
        "offline_lookups": lookups,
        "final_results_sha256": file_sha(output / "final-results-v1.json"),
        "relabel_proof_sha256": file_sha(output / "relabel-proof-v1.json"),
        "supplement_sha256": file_sha(output / SUPPLEMENT_NAME),
        "provider_calls": 0,
        "participant_code_executions": 0,
    }
    atomic_write_json(output / "summary.json", summary)
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True, help="consolidated directory of the frozen 800")
    parser.add_argument("--storage", type=Path, required=True, help="offline reorg storage (pinned engine copy)")
    parser.add_argument("--supplement", type=Path, required=True, help="post-freeze supplement storage")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--records-repository", default="staging-placeholder/hashsmash-reorg-records")
    args = parser.parse_args(argv)
    try:
        summary = build(args)
    except (BuildError, frozen.FrozenResultError, v1.VerificationError, OSError, KeyError, ValueError) as failure:
        print(f"error: {failure}", file=sys.stderr)
        return 2
    print(json.dumps({key: summary[key] for key in (
        "record_count", "post_freeze_record_count", "post_freeze_counts", "frozen_results",
        "final_results_sha256")}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
