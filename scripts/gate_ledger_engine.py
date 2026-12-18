#!/usr/bin/env python3
"""Deterministic scoring engine for submitter gate ledgers (hashsmash-gate-ledger-v2).

The engine is the only source of a published gate-ledger score. It validates the
ledger shape, cap identities, proof-line citation hashes and exact integer
arithmetic, then computes B = N*H + sum(cap_i*W_i) + direct gates and
time_log2 = log2(B/D) rounded upward to 12 digits. It never repairs a ledger.
Accounting adequacy (coverage, operation kinds, count direction) is the
accounting judge's responsibility; see judge/gate_ledger_review.py.
"""

from __future__ import annotations

import argparse
from decimal import ROUND_CEILING, Decimal, localcontext
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import addressed_memory_costs  # noqa: E402
from scripts import conservative_reorg_engine as d23  # noqa: E402  (the d23bcbe8 primitives)
from verifier.errors import VerificationError  # noqa: E402
from verifier.io import canonical_json_bytes, load_json_bytes, sha256_bytes  # noqa: E402

SCHEMA_VERSION = "hashsmash-gate-ledger-v2"
ADDRESSED_SCHEMA_VERSION = "hashsmash-gate-ledger-v3"
ADDRESSED_SCHEMA_PATH = ROOT / "schemas/hashsmash-gate-ledger-v3.schema.json"
ADDRESSED_GATES_PATH = ROOT / "cost-models/collision-gates-v3.json"
RESULT_VERSION = "hashsmash-gate-ledger-evaluation-v1"
LEDGER_PATH = "gate-ledger.json"
SCHEMA_PATH = ROOT / "schemas/hashsmash-gate-ledger-v2.schema.json"
POLICY_PATH = ROOT / "scoring-policies/hashsmash-gate-ledger-scoring-v2.json"
CAPS_PATH = ROOT / "scoring-policies/hashsmash-operation-gate-caps-v7.json"
GATES_PATH = d23.GATES_PATH
NUMERATORS_PATH = d23.HIST_NUMERATORS_PATH
TIME_UNIT = "canonical-complete-hash-equivalents"
MAX_LEDGER_BYTES = 256 * 1024
MAX_NODES = 20000
MAX_DEPTH = 32
MAX_BITS = 4096
MAX_EXPONENT = 4096
NEUTRAL_K = "K"
COUNT_BASES = {"exact", "worst_case", "program_enforced_limit", "lower_bound"}
CAP_TABLES = {
    "integer_caps_by_width", "pointer_dereference_caps_by_width",
    "full_product_caps", "old_word_ram_primitive_caps", "neutral_caps",
    "floating_point_caps", "hash_caps",
}
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._^+-]{0,127}\Z")
_TARGET = re.compile(r"(sha256|sha3-256|blake3)-r([1-9][0-9]?)\Z")
_LITERAL = re.compile(r"(?:0|[1-9][0-9]{0,1199})\Z")
_EXPONENT = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,40})?\Z")
_DECIMAL = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,40})?\Z")
_TIME = re.compile(r"[0-9]+\.[0-9]{12}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ROUNDS = {"sha256": (1, 64), "sha3-256": (1, 24), "blake3": (1, 7)}


def _fail(message: str):
    raise VerificationError(f"gate ledger: {message}")


def _fields(value, path: str, required: set[str]) -> dict:
    if not isinstance(value, dict):
        _fail(f"{path} must be an object")
    if set(value) != required:
        missing, extra = sorted(required - set(value)), sorted(set(value) - required)
        _fail(f"{path} fields mismatch (missing {missing}, unknown {extra})")
    return value


def _text(value, path: str, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        _fail(f"{path} must be a nonempty string of at most {maximum} characters")
    return value


class _Budget:
    def __init__(self):
        self.nodes = 0


def eval_expression(expression, path: str, budget: _Budget, depth: int = 0) -> int:
    """Exact nonnegative integer evaluation with size, depth and value bounds."""
    budget.nodes += 1
    if budget.nodes > MAX_NODES:
        _fail("expression node budget exceeded")
    if depth > MAX_DEPTH:
        _fail(f"{path} exceeds the expression depth limit")
    if not isinstance(expression, dict):
        _fail(f"{path} must be an expression object")
    op = expression.get("op")
    if not isinstance(op, str):
        _fail(f"{path}.op must be a string")
    if op == "literal":
        _fields(expression, path, {"op", "value"})
        value = expression["value"]
        if not isinstance(value, str) or not _LITERAL.fullmatch(value):
            _fail(f"{path}.value must be a canonical nonnegative decimal string")
        result = int(value)
    elif op in {"add", "multiply", "subtract"}:
        _fields(expression, path, {"op", "args"})
        args = expression["args"]
        if not isinstance(args, list) or not 1 <= len(args) <= 64 or (op == "subtract" and len(args) != 2):
            _fail(f"{path}.args has an invalid length")
        values = [eval_expression(item, f"{path}.args[{index}]", budget, depth + 1)
                  for index, item in enumerate(args)]
        if op == "add":
            result = sum(values)
        elif op == "multiply":
            result = 1
            for value in values:
                result *= value
                if result.bit_length() > MAX_BITS:
                    _fail(f"{path} exceeds 2^{MAX_BITS}")
        else:
            result = values[0] - values[1]
            if result < 0:
                _fail(f"{path} subtract produced a negative count")
    elif op == "ceil_power_of_two":
        _fields(expression, path, {"op", "exponent"})
        exponent = expression["exponent"]
        if not isinstance(exponent, str) or not _EXPONENT.fullmatch(exponent) or Decimal(exponent) > MAX_EXPONENT:
            _fail(f"{path}.exponent must be a decimal string at most {MAX_EXPONENT}")
        result = d23.decimal_power_two_ceiling(exponent)
    elif op == "ceil_div":
        _fields(expression, path, {"op", "numerator", "denominator"})
        numerator = eval_expression(expression["numerator"], f"{path}.numerator", budget, depth + 1)
        denominator = eval_expression(expression["denominator"], f"{path}.denominator", budget, depth + 1)
        if denominator <= 0:
            _fail(f"{path} ceil_div denominator must be positive")
        result = -(-numerator // denominator)
    else:
        _fail(f"{path} has unsupported op {op!r}")
    if result.bit_length() > MAX_BITS:
        _fail(f"{path} exceeds 2^{MAX_BITS}")
    return result


def neutral_k() -> int:
    legacy = d23.read_json(GATES_PATH)["legacy_conversions"][d23.LEGACY_CONVERSION_ID]
    return legacy["gate_cap_per_covered_primitive"]


def resolve_cap(cap, path: str, caps: dict, *, addressed_memory: bool = False) -> int:
    if addressed_memory and isinstance(cap, dict):
        table, name = cap.get("table"), cap.get("name")
        if table == addressed_memory_costs.TABLE:
            if not isinstance(name, str):
                _fail(f"{path}.name must name an addressed memory operation")
            fields = {"table", "name", "width", "address_bits"}
            if name in addressed_memory_costs.BULK_OPERATIONS:
                fields.add("max_bytes")
            _fields(cap, path, fields)
            try:
                return addressed_memory_costs.resolve(cap, caps)
            except ValueError as error:
                _fail(f"{path}: {error}")
        if table == "pointer_dereference_caps_by_width" or (
            table == "old_word_ram_primitive_caps" and isinstance(name, str)
            and name in addressed_memory_costs.RETIRED_WORD_OPERATIONS
        ):
            _fail(f"{path}: use addressed_memory_caps for memory operations")
    _fields(cap, path, {"table", "name", "width", "value"})
    if not isinstance(cap["table"], str) or cap["table"] not in CAP_TABLES or not isinstance(cap["name"], str):
        _fail(f"{path}.table is not a published cap table")
    width = cap["width"]
    if width is not None and (type(width) is not int or width < 1):
        _fail(f"{path}.width must be null or a positive integer")
    if type(cap["value"]) is not int or cap["value"] < 0:
        _fail(f"{path}.value must be a nonnegative integer")
    if cap["table"] == "neutral_caps":
        if cap["name"] != NEUTRAL_K or width is not None or cap["value"] != neutral_k():
            _fail(f"{path} neutral cap must be K (null width) at {neutral_k()}")
        return cap["value"]
    if cap["table"] in {"floating_point_caps", "hash_caps", "old_word_ram_primitive_caps"}:
        if width is not None:
            _fail(f"{path} {cap['table']} entries require null width")
        if cap["table"] == "old_word_ram_primitive_caps":
            # Published gate caps; unlike the d23bcbe8 historical rule, a random word is 0.
            entries = {item["id"]: item["gate_cap"] for item in d23.read_json(GATES_PATH)[
                "legacy_conversions"][d23.LEGACY_CONVERSION_ID]["covered_primitives"]}
        elif cap["table"] == "hash_caps":
            entries = {name: row["cap"] for name, row in caps["hash_caps"].items()}
        else:
            entries = caps["floating_point_caps"]
        if cap["name"] not in entries:
            _fail(f"{path} names no entry in {cap['table']}")
        if cap["value"] != entries[cap["name"]]:
            _fail(f"{path}: cap name/width/value mismatch")
        return cap["value"]
    try:
        return d23.resolve_cap(cap, caps)
    except (KeyError, TypeError):
        _fail(f"{path} names no entry in {cap['table']}")
    except VerificationError as error:
        _fail(f"{path}: {error}")


def proof_lines_from_bytes(data: bytes) -> list[str]:
    try:
        return data.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        _fail("proof must be UTF-8")


def validate_citations(citations, path: str, lines: list[str], *, allow_empty: bool = False) -> None:
    if not isinstance(citations, list) or len(citations) > 64 or (not citations and not allow_empty):
        _fail(f"{path} must list 1..64 proof citations")
    for index, citation in enumerate(citations):
        item = _fields(citation, f"{path}[{index}]", {"line", "text_sha256"})
        if not isinstance(item["text_sha256"], str) or not _SHA.fullmatch(item["text_sha256"]):
            _fail(f"{path}[{index}].text_sha256 must be a lowercase SHA-256")
    try:
        if citations:
            d23.validate_citations(citations, lines)
    except VerificationError as error:
        _fail(f"{path}: {error}")


def target_constants(target_id: str) -> tuple[int | None, int]:
    """Return (N, D). N is the per-round numerator registry value, if registered."""
    match = _TARGET.fullmatch(target_id) if isinstance(target_id, str) else None
    if match is None:
        _fail("target_id must name a SHA-256, SHA3-256 or BLAKE3 round")
    family, rounds = match.group(1), int(match.group(2))
    low, high = _ROUNDS[family]
    if not low <= rounds <= high:
        _fail(f"{target_id} is outside the supported round range")
    denominators = d23.read_json(GATES_PATH)["reference_gate_costs"]
    numerators = d23.read_json(NUMERATORS_PATH)["gate_counts"]
    numerator = numerators.get(target_id)
    if numerator is None and family == "blake3":
        numerator = 7172 + 8416 * (rounds - 1)
    return numerator, denominators[target_id]


def parse_ledger(data: bytes):
    if len(data) > MAX_LEDGER_BYTES:
        _fail(f"{LEDGER_PATH} exceeds {MAX_LEDGER_BYTES} bytes")
    try:
        return load_json_bytes(data, LEDGER_PATH)
    except VerificationError as error:
        _fail(str(error))
    except RecursionError:
        _fail(f"{LEDGER_PATH} nesting exceeds the parser limit")


def evaluate(ledger, lines: list[str], *, check_totals: bool = True, addressed_memory: bool = False) -> dict:
    """Validate and score a ledger against the exact proof lines. Raises on any failure.

    ``check_totals=False`` is only for authoring tools that fill in the declared totals.
    """
    _fields(ledger, "$", {
        "schema_version", "target_id", "memory_log2_bytes", "categories",
        "target_compressions", "direct_gate_components", "totals",
    })
    schema_version = ADDRESSED_SCHEMA_VERSION if addressed_memory else SCHEMA_VERSION
    if ledger["schema_version"] != schema_version:
        _fail(f"schema_version must equal {schema_version}")
    numerator, denominator = target_constants(ledger["target_id"])
    memory = ledger["memory_log2_bytes"]
    if not isinstance(memory, str) or not _DECIMAL.fullmatch(memory):
        _fail("memory_log2_bytes must be a nonnegative decimal string")
    caps = d23.read_json(CAPS_PATH)
    budget = _Budget()
    seen: set[str] = set()
    rows, gates = [], 0
    categories = ledger["categories"]
    if not isinstance(categories, list) or len(categories) > 256:
        _fail("categories must be an array of at most 256 items")
    for index, category in enumerate(categories):
        path = f"$.categories[{index}]"
        _fields(category, path, {"id", "description", "count", "count_basis", "cap", "citations"})
        identity = category["id"]
        if not isinstance(identity, str) or not _ID.fullmatch(identity) or identity in seen:
            _fail(f"{path}.id must be a unique identifier")
        seen.add(identity)
        _text(category["description"], f"{path}.description", 1024)
        if not isinstance(category["count_basis"], str) or category["count_basis"] not in COUNT_BASES:
            _fail(f"{path}.count_basis must be one of {sorted(COUNT_BASES)}")
        validate_citations(category["citations"], f"{path}.citations", lines)
        count = eval_expression(category["count"], f"{path}.count", budget)
        cap = resolve_cap(category["cap"], f"{path}.cap", caps, addressed_memory=addressed_memory)
        gates += count * cap
        rows.append({"kind": "category", "id": identity, "count": count, "cap": {**category["cap"], "value": cap},
                     "count_basis": category["count_basis"], "gates": count * cap})
    target = _fields(ledger["target_compressions"], "$.target_compressions", {"count", "citations"})
    compressions = eval_expression(target["count"], "$.target_compressions.count", budget)
    validate_citations(target["citations"], "$.target_compressions.citations", lines,
                       allow_empty=compressions == 0)
    if compressions:
        if numerator is None:
            _fail(f"{ledger['target_id']} has no registered per-round N; use direct gate components")
        gates += compressions * numerator
    rows.append({"kind": "target_compressions", "id": "target_compressions", "count": compressions,
                 "numerator_gate_count": numerator, "gates": compressions * (numerator or 0)})
    components = ledger["direct_gate_components"]
    if not isinstance(components, list) or len(components) > 64:
        _fail("direct_gate_components must be an array of at most 64 items")
    for index, component in enumerate(components):
        path = f"$.direct_gate_components[{index}]"
        _fields(component, path, {"id", "description", "gate_count", "citations"})
        identity = component["id"]
        if not isinstance(identity, str) or not _ID.fullmatch(identity) or identity in seen:
            _fail(f"{path}.id must be a unique identifier")
        seen.add(identity)
        _text(component["description"], f"{path}.description", 1024)
        validate_citations(component["citations"], f"{path}.citations", lines)
        value = eval_expression(component["gate_count"], f"{path}.gate_count", budget)
        gates += value
        rows.append({"kind": "direct", "id": identity, "gates": value})
    if gates < denominator:
        _fail("absolute gate work bound is below one canonical complete hash")
    time_log2 = d23.upward_log2_ratio(gates, denominator)
    score = upward_score(time_log2, memory)
    totals = _fields(ledger["totals"], "$.totals", {"absolute_gate_work_bound", "time_log2"})
    if not check_totals:
        pass
    elif totals["absolute_gate_work_bound"] != str(gates):
        _fail(f"totals.absolute_gate_work_bound must equal the engine result {gates}")
    elif not isinstance(totals["time_log2"], str) or not _TIME.fullmatch(totals["time_log2"]) \
            or totals["time_log2"] != time_log2:
        _fail(f"totals.time_log2 must equal the engine result {time_log2}")
    for row in rows:
        row["gates"] = str(row["gates"])
        if "count" in row:
            row["count"] = str(row["count"])
        row["share_of_bound"] = format(Decimal(row["gates"]) / Decimal(gates), ".6f")
    return {
        "schema_version": RESULT_VERSION,
        "target_id": ledger["target_id"],
        "numerator_gate_count": numerator,
        "denominator_gate_count": denominator,
        "absolute_gate_work_bound": str(gates),
        "time_log2": time_log2,
        "time_unit": TIME_UNIT,
        "memory_log2_bytes": memory,
        "normalized_time_memory_log2": score,
        "rows": rows,
        "identities": engine_identities(addressed_memory=addressed_memory),
    }


def upward_score(time_log2: str, memory: str) -> str:
    """time_log2 + max(0, memory - 20), exact and then rounded upward to 12 digits.

    Both inputs are bounded decimal strings, so a 128-digit context is exact; no
    default 28-digit rounding is involved.
    """
    with localcontext() as context:
        context.prec = 128
        context.rounding = ROUND_CEILING
        penalty = max(Decimal(0), Decimal(memory) - Decimal(20))
        total = Decimal(time_log2) + penalty
        return format(total.quantize(Decimal(1).scaleb(-d23.SERIAL_DIGITS)), f".{d23.SERIAL_DIGITS}f")


def with_totals(ledger: dict, lines: list[str], *, addressed_memory: bool = False) -> dict:
    """Return a copy whose declared totals equal the engine result (authoring helper)."""
    result = evaluate(ledger, lines, check_totals=False, addressed_memory=addressed_memory)
    value = json.loads(json.dumps(ledger))
    value["totals"] = {"absolute_gate_work_bound": result["absolute_gate_work_bound"],
                       "time_log2": result["time_log2"]}
    evaluate(value, lines, addressed_memory=addressed_memory)
    return value


def engine_identities(*, addressed_memory: bool = False) -> dict:
    result = {
        "engine_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "d23bcbe8_engine_sha256": sha256_bytes(Path(d23.__file__).read_bytes()),
        "ledger_schema_sha256": sha256_bytes(SCHEMA_PATH.read_bytes()),
        "operation_caps_sha256": sha256_bytes(CAPS_PATH.read_bytes()),
        "gate_model_sha256": sha256_bytes(GATES_PATH.read_bytes()),
        "numerators_sha256": sha256_bytes(NUMERATORS_PATH.read_bytes()),
    }
    if addressed_memory:
        result.update(
            ledger_schema_sha256=sha256_bytes(ADDRESSED_SCHEMA_PATH.read_bytes()),
            reference_gate_model_sha256=result["gate_model_sha256"],
            gate_model_sha256=sha256_bytes(ADDRESSED_GATES_PATH.read_bytes()),
            addressed_memory_costs_sha256=sha256_bytes(Path(addressed_memory_costs.__file__).read_bytes()),
            memory_lowering_sha256=sha256_bytes(Path(addressed_memory_costs.reference_caps.__file__).read_bytes()),
        )
    return result


def check_claim(result: dict, claim: dict, *, family: str, rounds: int) -> None:
    """The claim's time and memory must equal the engine output exactly."""
    expected_target = f"{family}-r{rounds}"
    if result["target_id"] != expected_target:
        _fail(f"target_id must equal the selected target {expected_target}")
    costs = claim.get("claim") if isinstance(claim, dict) else None
    if not isinstance(costs, dict):
        _fail("claim object is missing")
    if costs.get("time_unit") != TIME_UNIT:
        _fail(f"claim.time_unit must equal {TIME_UNIT}")
    if type(costs.get("time_log2")) not in (int, float) or float(costs["time_log2"]) != float(result["time_log2"]):
        _fail(f"claim.time_log2 must equal the engine result {result['time_log2']}")
    memory = costs.get("memory_log2_bytes")
    if type(memory) not in (int, float) or float(memory) != float(result["memory_log2_bytes"]):
        _fail("claim.memory_log2_bytes must equal the ledger memory_log2_bytes")


def evaluate_bytes(ledger_bytes: bytes, proof_bytes: bytes, *, addressed_memory: bool = False) -> dict:
    """Score untrusted ledger bytes; every malformed input is a VerificationError rejection."""
    ledger = parse_ledger(ledger_bytes)
    lines = proof_lines_from_bytes(proof_bytes)
    try:
        result = evaluate(ledger, lines, addressed_memory=addressed_memory)
    except VerificationError:
        raise
    except RecursionError:
        _fail("ledger nesting exceeds the evaluation limit")
    except (TypeError, KeyError, IndexError, AttributeError, ValueError, ArithmeticError) as error:
        _fail(f"malformed ledger ({type(error).__name__})")
    result["ledger_sha256"] = sha256_bytes(ledger_bytes)
    result["proof_sha256"] = sha256_bytes(proof_bytes)
    return result


def result_sha256(result: dict) -> str:
    return sha256_bytes(canonical_json_bytes(result))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    child = sub.add_parser("evaluate", help="validate and score a gate ledger")
    child.add_argument("--ledger", type=Path, required=True)
    child.add_argument("--proof", type=Path, required=True)
    child.add_argument("--claim", type=Path, help="also check claim.json time/memory equality")
    fill = sub.add_parser("fill-totals", help="print the ledger with engine-computed totals")
    fill.add_argument("--ledger", type=Path, required=True)
    fill.add_argument("--proof", type=Path, required=True)
    cite = sub.add_parser("cite", help="print the citation object for proof lines")
    cite.add_argument("--proof", type=Path, required=True)
    cite.add_argument("lines", type=int, nargs="+")
    parser.add_argument("--addressed-memory", action="store_true", help="use the v3 addressed-memory ledger policy")
    args = parser.parse_args(argv)
    try:
        if args.command == "cite":
            lines = proof_lines_from_bytes(args.proof.read_bytes())
            print(json.dumps([{"line": n, "text_sha256": hashlib.sha256(lines[n - 1].encode()).hexdigest()}
                              for n in args.lines], indent=1))
            return 0
        if args.command == "fill-totals":
            value = with_totals(parse_ledger(args.ledger.read_bytes()),
                                proof_lines_from_bytes(args.proof.read_bytes()), addressed_memory=args.addressed_memory)
            print(json.dumps(value, indent=1))
            return 0
        result = evaluate_bytes(args.ledger.read_bytes(), args.proof.read_bytes(), addressed_memory=args.addressed_memory)
        if args.claim:
            claim = load_json_bytes(args.claim.read_bytes(), str(args.claim))
            family, rounds = _TARGET.fullmatch(result["target_id"]).groups()
            check_claim(result, claim, family=family, rounds=int(rounds))
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (OSError, IndexError, VerificationError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
