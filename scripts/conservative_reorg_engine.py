#!/usr/bin/env python3
"""Build deterministic conservative reorg floors, scans, clusters, and ledgers."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from decimal import Decimal, ROUND_CEILING, localcontext
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from verifier.errors import VerificationError
from verifier.io import atomic_write_json, sha256_bytes


ROOT = Path(__file__).resolve().parents[1]
CAPS_PATH = ROOT / "scoring-policies/hashsmash-operation-gate-caps-v6.json"
GATES_PATH = ROOT / "cost-models/collision-gates-v2.json"
HIST_NUMERATORS_PATH = (
    ROOT / "cost-models/collision-gates-v2-historical-numerator-workloads-v1.json"
)
HIST_NORMALIZERS_PATH = (
    ROOT / "scoring-policies/hashsmash-score-only-v5-historical-source-normalizers-v2.json"
)
SCHEMA_VERSION = "hashsmash-conservative-reorg-v1"
SERIAL_DIGITS = 12
LEGACY_CONVERSION_ID = "collision-frontier-v5-k6375-v1"
DEFAULT_ANCHOR_TOLERANCE = Decimal("0.01")
ACCOUNTING_RE = re.compile(
    r"(?i)(account|operation|work|time|cost|ledger|compress|batch|gate|"
    r"preprocess|memory|fuel|operator|instruction|target|bound)"
)
NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_])(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)")
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.I,
)
RISK_PATTERNS = {
    "wasm_fuel": re.compile(
        r"(?i)\b(?:wasm|wasmtime)\b.*\bfuel\b|"
        r"\bfuel\b.*\b(?:wasm|wasmtime)\b|"
        r"\b(?:consume_fuel|set_fuel|get_fuel)\b|"
        r"\bGCAP\s*=\s*575000\b"
    ),
    "operator_units": re.compile(
        r"(?i)(?:one|each|per|count(?:ed|s)?|charge(?:d|s)?)"
        r".{0,48}\b(?:wasm\s+)?operator(?:s)?\b|"
        r"\boperator(?:s)?\b.{0,48}(?:one operation|unit|count|charge)"
    ),
    "floating_point": re.compile(
        r"(?i)(?:\b(?:count|charge|price|unit|operation|instruction)s?\b.{0,80}"
        r"\b(?:floating[- ]point|float(?:32|64)?|double|numpy|np\.)\b|"
        r"\b(?:floating[- ]point|float(?:32|64)?|double|numpy|np\.)\b.{0,80}"
        r"\b(?:count|charge|price|unit|operation|instruction)s?\b)"
    ),
    "library_call_unit": re.compile(
        r"(?i)\b(?:library|libc|runtime|function)\s+call\b.{0,48}"
        r"(?:one operation|one unit|single operation|counted once)"
    ),
    "bulk_memory": re.compile(
        r"(?i)(?:\b(?:count|charge|price|unit|operation|instruction|call|use)s?\b.{0,80}"
        r"\b(?:bulk memory|memory\.(?:copy|fill)|memcpy|memmove|memset)\b|"
        r"\b(?:bulk memory|memory\.(?:copy|fill)|memcpy|memmove|memset)\b.{0,80}"
        r"\b(?:count|charge|price|unit|operation|instruction|call|use)s?\b)"
    ),
    "per_statement": re.compile(r"(?i)\b(?:per|each)\s+(?:source\s+)?statement\b"),
}


def read_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as failure:
        raise VerificationError(f"{path}: invalid JSON ({failure})") from None


def file_sha(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def decimal_power_two_ceiling(exponent: str, factor: int = 1) -> int:
    decimal_exponent = Decimal(exponent)
    if not decimal_exponent.is_finite() or decimal_exponent < 0:
        raise VerificationError("power-of-two exponent must be finite and nonnegative")
    if type(factor) is not int or factor <= 0:
        raise VerificationError("power-of-two factor must be a positive integer")
    if decimal_exponent == decimal_exponent.to_integral_value():
        return factor * (1 << int(decimal_exponent))
    answers = []
    for precision in (192, 256):
        with localcontext() as context:
            context.prec = precision
            value = (Decimal(2) ** decimal_exponent) * Decimal(factor)
            answers.append(int(value.next_plus().to_integral_value(rounding=ROUND_CEILING)))
    if answers[0] != answers[1]:
        raise VerificationError("power-of-two ceiling is too close to an integer boundary")
    return answers[0]


def upward_log2_ratio(numerator: int, denominator: int, digits: int = SERIAL_DIGITS) -> str:
    if numerator <= 0 or denominator <= 0:
        raise VerificationError("log2 ratio requires positive integers")
    values = []
    quantum = Decimal(1).scaleb(-digits)
    for precision in (128, 192):
        with localcontext() as context:
            context.prec = precision
            value = (Decimal(numerator) / Decimal(denominator)).ln() / Decimal(2).ln()
            values.append(value.quantize(quantum, rounding=ROUND_CEILING))
    if values[0] != values[1]:
        raise VerificationError("log2 serialization is unstable")
    return format(values[0], f".{digits}f")


def decimal_log2_ratio(numerator: int, denominator: int) -> Decimal:
    if numerator <= 0 or denominator <= 0:
        raise VerificationError("log2 ratio requires positive integers")
    values = []
    for precision in (128, 192):
        with localcontext() as context:
            context.prec = precision
            values.append(
                (Decimal(numerator) / Decimal(denominator)).ln() / Decimal(2).ln()
            )
    if abs(values[0] - values[1]) > Decimal("1e-100"):
        raise VerificationError("log2 ratio is unstable")
    return values[1]


def decimal_add(left: str, right: str, digits: int = SERIAL_DIGITS) -> str:
    quantum = Decimal(1).scaleb(-digits)
    return format(
        (Decimal(left) + Decimal(right)).quantize(quantum, rounding=ROUND_CEILING),
        f".{digits}f",
    )


def target_constants(target_id: str) -> tuple[int, int, int]:
    gates = read_json(GATES_PATH)["reference_gate_costs"]
    historical_n = read_json(HIST_NUMERATORS_PATH)["gate_counts"]
    historical_c = read_json(HIST_NORMALIZERS_PATH)["entries"]
    if target_id in historical_n and target_id in historical_c:
        return (
            historical_c[target_id]["source_reference_operation_cost"],
            historical_n[target_id],
            gates[target_id],
        )
    match = re.fullmatch(r"blake3-r([1-7])", target_id)
    if match:
        rounds = int(match.group(1))
        numerator = 7172 + 8416 * (rounds - 1)
        return 222 + 208 * (rounds - 1), numerator, gates[target_id]
    raise VerificationError(f"{target_id}: no trusted C/N/D constants")


def evidence_path(rebuild: Path, family: str, submission_id: str) -> Path:
    path = rebuild / family / f"{submission_id}.json"
    if not path.is_file():
        raise VerificationError(f"{submission_id}: rebuilt evidence missing")
    return path


def proof_lines(packet: dict) -> list[str]:
    text = packet.get("submission", {}).get("proof_markdown_line_numbered")
    if not isinstance(text, str):
        raise VerificationError("rebuilt packet omitted numbered proof")
    result = []
    for raw in text.splitlines():
        match = re.match(r"^\d{6} \| ?(.*)$", raw)
        result.append(match.group(1) if match else raw)
    return result


def floor_row(row: dict, packet_path: Path, packet: dict, inventory_sha: str) -> dict:
    claim = packet["submission"]["intake_report"]["claim"]["claim"]
    accepted = row["accepted_metrics"]
    for key in ("time_log2", "memory_log2_bytes", "success_probability"):
        if claim.get(key) != accepted.get(key):
            raise VerificationError(f"{row['submission_id']}: accepted anchor mismatch for {key}")
    c_value, n_value, d_value = target_constants(row["target_id"])
    cap = 6375
    factor = max(n_value, cap * c_value)
    absolute = decimal_power_two_ceiling(str(accepted["time_log2"]), factor)
    time_value = upward_log2_ratio(absolute, d_value)
    penalty = max(Decimal(0), Decimal(str(accepted["memory_log2_bytes"])) - Decimal(20))
    score = decimal_add(time_value, str(penalty))
    proof = packet["submission"]["intake_report"]["proof"]
    return {
        "schema_version": SCHEMA_VERSION,
        "submission_id": row["submission_id"],
        "family": row["family"],
        "target_id": row["target_id"],
        "rounds": row["rounds"],
        "accepted_anchor": {
            "time_log2": str(accepted["time_log2"]),
            "memory_log2_bytes": str(accepted["memory_log2_bytes"]),
            "success_probability": str(accepted["success_probability"]),
            "time_unit": accepted["time_unit"],
        },
        "constants": {"C": c_value, "N": n_value, "D": d_value, "cap_max": cap},
        "absolute_gate_work_bound": str(absolute),
        "time_log2": time_value,
        "score": score,
        "pareto_tuple": [row["rounds"], score],
        "provenance": {
            "inventory_sha256": inventory_sha,
            "rebuilt_packet_sha256": file_sha(packet_path),
            "package_sha256": row["package_sha256"],
            "dossier_sha256": row["dossier_sha256"],
            "certificate_report_sha256": row["certificate_report_sha256"],
            "target_config_sha256": row["target_config_sha256"],
            "proof_sha256": proof["sha256"],
            "proof_line_numbered_sha256": proof["line_numbered_sha256"],
            "gate_model_sha256": file_sha(GATES_PATH),
            "operation_caps_sha256": file_sha(CAPS_PATH),
            "reference_gate_costs_source_sha256": file_sha(
                ROOT / "scripts/reference_gate_costs.py"
            ),
            "engine_source_sha256": file_sha(Path(__file__)),
            "historical_numerators_sha256": file_sha(HIST_NUMERATORS_PATH),
            "historical_normalizers_sha256": file_sha(HIST_NORMALIZERS_PATH),
        },
    }


def risk_matches(
    lines: list[str],
    restrictions: list[str],
    source_texts: dict[str, str] | None = None,
) -> list[dict]:
    matches = []
    seen = set()
    sources = [("proof", index + 1, line) for index, line in enumerate(lines)]
    sources += [
        ("claim.restrictions", index + 1, value)
        for index, value in enumerate(restrictions)
        if isinstance(value, str)
    ]
    if source_texts is not None:
        if not isinstance(source_texts, dict):
            raise VerificationError("rebuilt packet source texts must be an object")
        for path, text in sorted(source_texts.items()):
            if not isinstance(path, str) or not isinstance(text, str):
                raise VerificationError("rebuilt packet source texts must map paths to text")
            sources.extend(
                (f"source:{path}", index + 1, line)
                for index, line in enumerate(text.splitlines())
            )
    for source, line_number, text in sources:
        for flag, pattern in RISK_PATTERNS.items():
            if pattern.search(text):
                identity = (flag, source, line_number, text)
                if identity not in seen:
                    seen.add(identity)
                    matches.append({
                        "flag": flag, "source": source, "line": line_number, "text": text,
                    })
    return matches


def accounting_signature(lines: list[str]) -> tuple[set[str], Counter]:
    selected = [line for line in lines if ACCOUNTING_RE.search(line)]
    normalized = []
    numbers = Counter()
    for line in selected:
        numbers.update(NUMBER_RE.findall(line))
        value = NUMBER_RE.sub("<n>", line.lower())
        value = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "<id>", value)
        value = " ".join(value.split())
        if value:
            normalized.append(value)
    shingles = set()
    for line in normalized:
        words = line.split()
        if len(words) < 5:
            shingles.add(" ".join(words))
        else:
            shingles.update(" ".join(words[i:i + 5]) for i in range(len(words) - 4))
    return shingles, numbers


class UnionFind:
    def __init__(self, values):
        self.parent = {value: value for value in values}

    def find(self, value):
        while self.parent[value] != value:
            self.parent[value] = self.parent[self.parent[value]]
            value = self.parent[value]
        return value

    def union(self, left, right):
        left, right = self.find(left), self.find(right)
        if left != right:
            self.parent[max(left, right)] = min(left, right)


def build_families(records: list[dict]) -> list[dict]:
    ids = [record["submission_id"] for record in records]
    by_id = {record["submission_id"]: record for record in records}
    prefixes = {value[:8]: value for value in ids}
    union = UnionFind(ids)
    source_groups = defaultdict(list)
    for record in records:
        if record["source_hashes"]:
            source_groups[(record["family"], tuple(record["source_hashes"]))].append(
                record["submission_id"]
            )
        for gen_hash in record["gen_c_hashes"]:
            source_groups[(record["family"], "GEN_C", gen_hash)].append(
                record["submission_id"]
            )
        for reference in record["derivative_refs"]:
            target = by_id.get(reference) or by_id.get(prefixes.get(reference[:8], ""))
            if target and target["family"] == record["family"]:
                union.union(record["submission_id"], target["submission_id"])
    for members in source_groups.values():
        if len(members) > 1:
            for member in members[1:]:
                union.union(members[0], member)

    buckets = defaultdict(list)
    for record in records:
        shingles = record["shingles"]
        if len(shingles) < 20:
            continue
        for token in sorted(shingles)[:40]:
            buckets[(record["family"], token)].append(record["submission_id"])
    candidate_pairs = set()
    for members in buckets.values():
        if 1 < len(members) <= 80:
            for index, left in enumerate(members):
                for right in members[index + 1:]:
                    candidate_pairs.add((min(left, right), max(left, right)))
    for left, right in sorted(candidate_pairs):
        a, b = by_id[left]["shingles"], by_id[right]["shingles"]
        similarity = len(a & b) / max(1, len(a | b))
        if similarity >= Decimal("0.92"):
            union.union(left, right)

    groups = defaultdict(list)
    for value in ids:
        groups[union.find(value)].append(value)
    result = []
    for number, members in enumerate(sorted(groups.values(), key=lambda values: min(values)), 1):
        members.sort()
        representative = max(
            members,
            key=lambda value: (
                by_id[value]["proof_line_count"],
                by_id[value]["source_bytes"],
                value,
            ),
        )
        base = by_id[representative]["numbers"]
        diffs = {}
        for member in members:
            current = by_id[member]["numbers"]
            diffs[member] = {
                "added": dict(sorted((current - base).items())),
                "removed": dict(sorted((base - current).items())),
            }
        result.append({
            "family_id": f"F{number:04d}",
            "target_family": by_id[representative]["family"],
            "representative": representative,
            "members": members,
            "member_count": len(members),
            "accounting_number_diffs": diffs,
        })
    return result


def eval_expr(expression) -> int:
    if not isinstance(expression, dict) or set(expression) - {
        "op", "value", "args", "exponent", "numerator", "denominator"
    }:
        raise VerificationError("invalid integer expression")
    operation = expression.get("op")
    if operation == "literal":
        value = expression.get("value")
        if not isinstance(value, str) or not value.isdigit():
            raise VerificationError("literal must be a nonnegative decimal string")
        return int(value)
    if operation in {"add", "multiply"}:
        args = expression.get("args")
        if not isinstance(args, list) or not args:
            raise VerificationError(f"{operation} requires nonempty args")
        values = [eval_expr(value) for value in args]
        return sum(values) if operation == "add" else product(values)
    if operation == "subtract":
        args = expression.get("args")
        if not isinstance(args, list) or len(args) != 2:
            raise VerificationError("subtract requires two args")
        value = eval_expr(args[0]) - eval_expr(args[1])
        if value < 0:
            raise VerificationError("subtract produced a negative count")
        return value
    if operation == "ceil_power_of_two":
        exponent = expression.get("exponent")
        if not isinstance(exponent, str):
            raise VerificationError("ceil_power_of_two exponent must be a string")
        return decimal_power_two_ceiling(exponent)
    if operation == "ceil_div":
        numerator, denominator = eval_expr(expression["numerator"]), eval_expr(expression["denominator"])
        if denominator <= 0:
            raise VerificationError("ceil_div denominator must be positive")
        return (numerator + denominator - 1) // denominator
    raise VerificationError(f"unsupported integer expression op: {operation}")


def product(values):
    result = 1
    for value in values:
        result *= value
    return result


def resolve_cap(cap: dict, table: dict) -> int:
    required = {"table", "name", "width", "value"}
    if not isinstance(cap, dict) or set(cap) != required:
        raise VerificationError("invalid cap identity")
    width = str(cap["width"]) if cap["width"] is not None else None
    if cap["table"] == "integer_caps_by_width":
        expected = table["integer_caps_by_width"][width][cap["name"]]
    elif cap["table"] == "pointer_dereference_caps_by_width":
        expected = table["c_fixed_width_operators"]["pointer_dereference_caps_by_width"][width][cap["name"]]
    elif cap["table"] == "full_product_caps":
        expected = table["full_product_caps"][cap["name"]]
    elif cap["table"] == "old_word_ram_primitive_caps":
        if cap["width"] is not None:
            raise VerificationError("old word-RAM primitive caps require null width")
        legacy = read_json(GATES_PATH)["legacy_conversions"][LEGACY_CONVERSION_ID]
        primitive_caps = {
            item["id"]: item["gate_cap"] for item in legacy["covered_primitives"]
        }
        primitive_caps["independent-uniform-random256"] = legacy[
            "gate_cap_per_covered_primitive"
        ]
        expected = primitive_caps[cap["name"]]
    else:
        raise VerificationError("unknown cap table")
    if cap["value"] != expected:
        raise VerificationError("cap name/width/value mismatch")
    return expected


def validate_citations(citations: list[dict], lines: list[str]) -> None:
    if not isinstance(citations, list) or not citations:
        raise VerificationError("ledger item requires proof citations")
    for citation in citations:
        if not isinstance(citation, dict) or set(citation) != {"line", "text_sha256"}:
            raise VerificationError("invalid proof citation")
        line = citation["line"]
        if type(line) is not int or not 1 <= line <= len(lines):
            raise VerificationError("cited proof line does not exist")
        digest = hashlib.sha256(lines[line - 1].encode()).hexdigest()
        if digest != citation["text_sha256"]:
            raise VerificationError("cited proof line hash mismatch")


def evaluate_ledger(ledger: dict, lines: list[str], floor_score: str) -> dict:
    required = {
        "schema_version", "submission_id", "target_id", "memory_log2_bytes",
        "accepted_anchor", "accepted_old_unit_total", "categories", "target_compressions",
        "direct_gate_components",
    }
    if not isinstance(ledger, dict) or set(ledger) != required:
        raise VerificationError("ledger fields do not match schema")
    if ledger["schema_version"] != "hashsmash-tightening-ledger-v1":
        raise VerificationError("unsupported tightening ledger schema")
    c_value, n_value, d_value = target_constants(ledger["target_id"])
    caps = read_json(CAPS_PATH)
    covered = 0
    gates = 0
    for category in ledger["categories"]:
        if set(category) != {"id", "count", "cap", "citations"}:
            raise VerificationError("invalid category fields")
        validate_citations(category["citations"], lines)
        count = eval_expr(category["count"])
        covered += count
        gates += count * resolve_cap(category["cap"], caps)
    target = ledger["target_compressions"]
    if set(target) != {"count", "citations"}:
        raise VerificationError("invalid target compression fields")
    validate_citations(target["citations"], lines)
    target_count = eval_expr(target["count"])
    covered += target_count * c_value
    gates += target_count * n_value
    for component in ledger["direct_gate_components"]:
        if set(component) != {"id", "covered_old_units", "gate_count", "citations"}:
            raise VerificationError("invalid direct component fields")
        validate_citations(component["citations"], lines)
        covered += eval_expr(component["covered_old_units"])
        gates += eval_expr(component["gate_count"])
    accepted = eval_expr(ledger["accepted_old_unit_total"])
    anchor = ledger["accepted_anchor"]
    if not isinstance(anchor, dict) or set(anchor) - {
        "time_log2", "rounding_tolerance_log2"
    } or "time_log2" not in anchor:
        raise VerificationError("invalid accepted anchor")
    anchor_time = Decimal(anchor["time_log2"])
    tolerance = Decimal(
        anchor.get("rounding_tolerance_log2", str(DEFAULT_ANCHOR_TOLERANCE))
    )
    if not anchor_time.is_finite() or not tolerance.is_finite() or tolerance < 0:
        raise VerificationError("accepted anchor values must be finite and nonnegative")
    accepted_time = decimal_log2_ratio(accepted, c_value)
    lower = anchor_time - tolerance
    if accepted_time < lower or accepted_time > anchor_time:
        raise VerificationError(
            "accepted_old_unit_total does not match accepted anchor: "
            f"log2(total/C)={format(accepted_time, '.18f')} is outside "
            f"[{format(lower, '.18f')}, {format(anchor_time, '.18f')}]"
        )
    if covered != accepted:
        raise VerificationError(
            f"ledger partition does not reconcile: covered={covered}, accepted={accepted}"
        )
    time_value = upward_log2_ratio(gates, d_value)
    penalty = max(Decimal(0), Decimal(ledger["memory_log2_bytes"]) - Decimal(20))
    score = decimal_add(time_value, str(penalty))
    delta = Decimal(floor_score) - Decimal(score)
    return {
        "submission_id": ledger["submission_id"],
        "target_id": ledger["target_id"],
        "absolute_gate_work_bound": str(gates),
        "accepted_anchor_time_log2": str(anchor_time),
        "accepted_anchor_tolerance_log2": str(tolerance),
        "accepted_old_unit_time_log2": format(accepted_time, ".18f"),
        "accepted_old_unit_total": str(accepted),
        "covered_old_unit_total": str(covered),
        "time_log2": time_value,
        "score": score,
        "improvement_from_conservative_floor": format(delta, f".{SERIAL_DIGITS}f"),
    }


def build(args) -> None:
    inventory_path = args.inventory.resolve()
    rebuild = args.rebuild.resolve()
    output = args.output.resolve()
    inventory = read_json(inventory_path)
    rows = inventory["canonical_eligible_submissions"]
    inventory_sha = file_sha(inventory_path)
    floors, risks, records = [], [], []
    for row in rows:
        path = evidence_path(rebuild, row["family"], row["submission_id"])
        packet = read_json(path)
        lines = proof_lines(packet)
        floors.append(floor_row(row, path, packet, inventory_sha))
        restrictions = packet["submission"]["intake_report"]["claim"].get("restrictions", [])
        source_texts = packet["submission"].get("untrusted_experiment_source_texts", {})
        matches = risk_matches(lines, restrictions, source_texts)
        risks.append({
            "submission_id": row["submission_id"],
            "family": row["family"],
            "target_id": row["target_id"],
            "flagged": bool(matches),
            "matches": matches,
        })
        files = packet["submission"]["intake_report"].get("files", [])
        source_files = [
            item for item in files
            if item["path"].startswith("experiments/") and item["path"] != "experiments/manifest.json"
        ]
        text = "\n".join(lines)
        derivative_refs = set(UUID_RE.findall(text))
        derivative_refs.update(
            re.findall(r"(?i)(?:derivative|upgrade|based on|credited)[^.\n]{0,80}\b([0-9a-f]{8})\b", text)
        )
        shingles, numbers = accounting_signature(lines)
        gen_c_hashes = sorted(set(re.findall(
            r"(?i)\bGEN_C\b.{0,100}\b(?:SHA-?256|hash)\b[^0-9a-f]{0,16}([0-9a-f]{64})",
            text,
        )))
        records.append({
            "submission_id": row["submission_id"],
            "family": row["family"],
            "target_id": row["target_id"],
            "proof_line_count": len(lines),
            "source_bytes": sum(item["size_bytes"] for item in source_files),
            "source_hashes": sorted(item["sha256"] for item in source_files),
            "gen_c_hashes": gen_c_hashes,
            "derivative_refs": sorted(derivative_refs),
            "shingles": shingles,
            "numbers": numbers,
        })
    families = build_families(records)
    flag_counts = Counter(
        match["flag"] for row in risks for match in row["matches"]
    )
    flag_case_counts = Counter()
    for risk in risks:
        flag_case_counts.update({match["flag"] for match in risk["matches"]})
    family_counts = Counter(row["family"] for row in rows)
    target_counts = Counter(row["target_id"] for row in rows)
    scores = sorted(Decimal(row["score"]) for row in floors)
    summary = {
        "schema_version": SCHEMA_VERSION,
        "submission_count": len(rows),
        "counts_by_family": dict(sorted(family_counts.items())),
        "counts_by_target": dict(sorted(target_counts.items())),
        "family_cluster_count": len(families),
        "singleton_count": sum(family["member_count"] == 1 for family in families),
        "flagged_submission_count": sum(row["flagged"] for row in risks),
        "flagged_case_counts_by_type": dict(sorted(flag_case_counts.items())),
        "flag_match_counts_by_type": dict(sorted(flag_counts.items())),
        "floor_distribution": {
            "min": format(scores[0], f".{SERIAL_DIGITS}f"),
            "p25": format(scores[len(scores) // 4], f".{SERIAL_DIGITS}f"),
            "median": format(scores[len(scores) // 2], f".{SERIAL_DIGITS}f"),
            "p75": format(scores[(3 * len(scores)) // 4], f".{SERIAL_DIGITS}f"),
            "max": format(scores[-1], f".{SERIAL_DIGITS}f"),
        },
        "inputs": {
            "inventory": str(inventory_path),
            "inventory_sha256": inventory_sha,
            "rebuild": str(rebuild),
            "rebuild_receipt_sha256": file_sha(rebuild / "rebuild-receipt.json"),
        },
        "provider_calls": 0,
        "participant_code_executions": 0,
    }
    output.mkdir(parents=False, exist_ok=False)
    atomic_write_json(output / "conservative-floors.json", {
        "schema_version": SCHEMA_VERSION, "rows": floors,
    })
    atomic_write_json(output / "accepted-unit-risk-scan.json", {
        "schema_version": SCHEMA_VERSION, "rows": risks,
    })
    atomic_write_json(output / "families.json", {
        "schema_version": SCHEMA_VERSION, "families": families,
    })
    atomic_write_json(output / "summary.json", summary)
    print(json.dumps(summary, indent=2, sort_keys=True))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    build_parser = subparsers.add_parser("build")
    build_parser.add_argument("--inventory", type=Path, required=True)
    build_parser.add_argument("--rebuild", type=Path, required=True)
    build_parser.add_argument("--output", type=Path, required=True)
    ledger_parser = subparsers.add_parser("evaluate-ledger")
    ledger_parser.add_argument("--ledger", type=Path, required=True)
    ledger_parser.add_argument("--proof", type=Path, required=True)
    ledger_parser.add_argument("--floor-score", required=True)
    try:
        args = parser.parse_args(argv)
        if args.command == "build":
            build(args)
        else:
            ledger = read_json(args.ledger)
            lines = args.proof.read_text().splitlines()
            print(json.dumps(evaluate_ledger(ledger, lines, args.floor_score),
                             indent=2, sort_keys=True))
        return 0
    except (OSError, KeyError, TypeError, ValueError, VerificationError) as failure:
        print(f"error: {failure}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
