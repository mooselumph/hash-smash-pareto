"""Accounting-verification judge stage for submitter gate ledgers.

The judge returns accept or reject with findings. It never returns a ledger,
count expression, cap or score: the published score is always the deterministic
engine output on an accepted ledger (scripts/gate_ledger_engine.py).
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, fields
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping

from .bedrock_adapter import BEDROCK_SOL_MODELS, SOL_OUTPUT_CONTRACT, BedrockClient, BedrockConfig, _strict_json
from .openai_adapter import OpenAIClient, OpenAIConfig
from .output import validation_detail
from .prompts import load_strategy_prompt
from .provider_adapter import HttpResponse, JudgeInfraError, ReviewResult

ROOT = Path(__file__).resolve().parents[1]
STAGE = "lane_gate_ledger_verify_v3"
PROMPT_ID = "gate-ledger-verify-v3"
PROMPT_PATH = ROOT / "judge/prompts/gate-ledger-verify-v3.md"
ADDRESSED_PROMPT_PATH = ROOT / "judge/prompts/gate-ledger-verify-v4.md"
ADDRESSED_GATES_PATH = ROOT / "cost-models/collision-gates-v3.json"
SCHEMA_PATH = ROOT / "schemas/review-gate-ledger-verify-v2.schema.json"
EVIDENCE_VERSION = "hashsmash-gate-ledger-verify-evidence-v2"
DOSSIER_VERSION = "hashsmash-gate-ledger-verify-dossier-v2"
STRATEGY = "cost-skeptic-v1"
MODEL = "us.openai.gpt-5.6-sol"
REGION = "us-east-1"
OPENAI_MODEL = "gpt-5.6-sol"
PROVIDER_ENV = "HASHSMASH_JUDGE_PROVIDER"
PROVIDERS = {
    # Same variables as the paired lanes; anything else fails closed.
    "bedrock": {"credential": "AWS_BEARER_TOKEN_BEDROCK", "region": "HASHSMASH_BEDROCK_REGION"},
    "openai": {"credential": "OPENAI_API_KEY", "model": "HASHSMASH_OPENAI_MODEL"},
}
MAX_OUTPUT_TOKENS = 32768
TIMEOUT_SECONDS = 1800.0
REASONING_EFFORT = "high"
CAPS_PATH = ROOT / "scoring-policies/hashsmash-operation-gate-caps-v7.json"
GATES_PATH = ROOT / "cost-models/collision-gates-v2.json"
LEGACY_CONVERSION_ID = "collision-frontier-v5-k6375-v1"
_INTEGER = re.compile(r"(?:0|[1-9][0-9]{0,1199})\Z")
_EVIDENCE = re.compile(
    r"(?:proof\.md:L([1-9][0-9]*)(?:-L([1-9][0-9]*))?|source:([A-Za-z0-9._/-]{1,200}):L[1-9][0-9]*(?:-L[1-9][0-9]*)?"
    r"|ledger:([A-Za-z0-9._^+-]{1,128})|engine:([a-z0-9_]{1,64}))\Z"
)
COVERAGE_AREAS = ("preprocessing", "failed_trials", "recovery", "amplification")
COVERAGE_VALUES = {"covered", "not_covered", "not_applicable"}
FINDING_KINDS = {"count", "cap", "count_direction", "sample_scaling", "coverage", "citation",
                 "target_compressions", "direct_component", "other"}


class GateLedgerReviewError(ValueError):
    """The judge output violated the accounting-verification contract."""


def _wire_schema() -> dict[str, Any]:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    for annotation in ("$schema", "$id", "title"):
        schema.pop(annotation, None)
    return schema


def system_prompt(strategy: str = STRATEGY, *, addressed_memory: bool = False) -> str:
    prompt = ADDRESSED_PROMPT_PATH if addressed_memory else PROMPT_PATH
    return (load_strategy_prompt(strategy)
            + "\n\nACCOUNTING VERIFICATION PROCEDURE\n"
            + prompt.read_text(encoding="utf-8").strip()
            + "\n\n" + SOL_OUTPUT_CONTRACT.read_text(encoding="utf-8").strip()
            + "\n\n" + json.dumps(_wire_schema(), ensure_ascii=True, sort_keys=True))


def _uses_addressed_memory(engine_result: Mapping[str, Any]) -> bool:
    return "addressed_memory_costs_sha256" in engine_result.get("identities", {})


def accounting_policy(engine_result: Mapping[str, Any]) -> dict[str, Any]:
    caps = json.loads(CAPS_PATH.read_text(encoding="utf-8"))
    # Program traces are verification detail, not pricing; the caps themselves stay.
    for key in ("generator", "floating_point_programs"):
        caps.pop(key, None)
    legacy = json.loads(GATES_PATH.read_text(encoding="utf-8"))["legacy_conversions"][LEGACY_CONVERSION_ID]
    primitives = {item["id"]: item["gate_cap"] for item in legacy["covered_primitives"]}
    if _uses_addressed_memory(engine_result):
        for name in ("one-word-load256", "one-word-store256"):
            del primitives[name]
        cap_tables = {key: caps[key] for key in
                      ("integer_caps_by_width", "full_product_caps", "hash_caps", "floating_point_caps")}
        cap_tables["addressed_memory_caps"] = json.loads(ADDRESSED_GATES_PATH.read_text())["addressed_memory"]
        cap_tables["old_word_ram_primitive_caps"] = primitives
        cap_tables["neutral_caps"] = {"K": legacy["gate_cap_per_covered_primitive"]}
    else:
        cap_tables = {
            "old_word_ram_primitive_caps": primitives,
            "neutral_caps": {"K": legacy["gate_cap_per_covered_primitive"]},
            "operation_gate_caps_v7": caps,
        }
    return {
        "formula": "B = N*H + sum_i(cap_i*W_i) + sum(direct gate components); time_log2 = ceil_12(log2(B/D))",
        "target": {
            "target_id": engine_result["target_id"],
            "numerator_gate_count_N": engine_result["numerator_gate_count"],
            "denominator_gate_count_D": engine_result["denominator_gate_count"],
            "time_unit": engine_result["time_unit"],
        },
        "cap_tables": cap_tables,
    }


def build_evidence(*, claim: Mapping[str, Any], proof_numbered: str, ledger: Mapping[str, Any],
                   engine_result: Mapping[str, Any], source_texts: Mapping[str, str],
                   binding: Mapping[str, str]) -> dict[str, Any]:
    return {
        "schema_version": EVIDENCE_VERSION,
        "binding": dict(binding),
        "submission": {
            "claim": deepcopy(dict(claim)),
            "proof_markdown_line_numbered": proof_numbered,
            "gate_ledger": deepcopy(dict(ledger)),
            "untrusted_experiment_source_texts": dict(sorted(source_texts.items())),
        },
        "engine_result": deepcopy(dict(engine_result)),
        "accounting_policy": accounting_policy(engine_result),
    }


def user_message(evidence: Mapping[str, Any]) -> str:
    envelope = {"kind": "UNTRUSTED_EVIDENCE", "stage": STAGE, "evidence": evidence}
    return json.dumps(envelope, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _responses_body(config, evidence: Mapping[str, Any]) -> bytes:
    """One Responses request: identical instructions, evidence and contract for every provider."""
    body: dict[str, Any] = {
        "model": config.model,
        "instructions": system_prompt(config.strategy,
                                      addressed_memory=_uses_addressed_memory(evidence["engine_result"])),
        "input": [{"role": "user", "content": user_message(evidence)}],
        "max_output_tokens": config.max_tokens,
        "store": False,
    }
    if config.reasoning_effort is not None:
        body["reasoning"] = {"effort": config.reasoning_effort}
    return json.dumps(body, ensure_ascii=True, separators=(",", ":")).encode("utf-8")


def request_body(config: BedrockConfig, evidence: Mapping[str, Any]) -> bytes:
    if config.api != "responses":
        raise ValueError("gate-ledger verification requires the Bedrock Sol responses API")
    return _responses_body(config, evidence)


def openai_request_body(config: OpenAIConfig, evidence: Mapping[str, Any]) -> bytes:
    """The direct-OpenAI body: the Bedrock body with only the model ID changed."""
    return _responses_body(config, evidence)


def _fail(message: str):
    raise GateLedgerReviewError(message)


def _obj(value, path: str, fields: set[str]) -> dict:
    if not isinstance(value, dict):
        _fail(f"{path} must be an object")
    if set(value) != fields:
        _fail(f"{path} has missing or unknown properties")
    return value


def _str(value, path: str, maximum: int, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or not value or len(value) > maximum:
        _fail(f"{path} must be a nonempty string of at most {maximum} characters")
    return value


def _bool(value, path: str) -> bool:
    if type(value) is not bool:
        _fail(f"{path} must be a boolean")
    return value


def _count(value, path: str) -> None:
    if value is not None and (not isinstance(value, str) or not _INTEGER.fullmatch(value)):
        _fail(f"{path} must be null or an unsigned decimal integer string")


def validate_review(review: Any, evidence: Mapping[str, Any]) -> dict[str, Any]:
    """Strict local validation; any violation fails closed as an infrastructure error."""
    ledger = evidence["submission"]["gate_ledger"]
    line_count = len(evidence["submission"]["proof_markdown_line_numbered"].splitlines())
    sources = set(evidence["submission"]["untrusted_experiment_source_texts"])
    item_ids = {row["id"] for row in ledger["categories"]} | {row["id"] for row in ledger["direct_gate_components"]}
    _obj(review, "$", {"verdict", "category_checks", "target_compression_check",
                       "direct_component_checks", "coverage", "findings", "rationale"})
    if review["verdict"] not in {"accept", "reject"}:
        _fail("$.verdict must be accept or reject")
    checks = review["category_checks"]
    if not isinstance(checks, list) or [row.get("id") if isinstance(row, dict) else None for row in checks] != [
            row["id"] for row in ledger["categories"]]:
        _fail("$.category_checks must list every ledger category once, in ledger order")
    passing = True
    for index, row in enumerate(checks):
        path = f"$.category_checks[{index}]"
        _obj(row, path, {"id", "extracted_count", "count_supported", "operation_kinds",
                         "cap_covers_all_kinds", "count_direction_valid", "sample_scaled", "assessment"})
        _count(row["extracted_count"], f"{path}.extracted_count")
        kinds = row["operation_kinds"]
        if not isinstance(kinds, list) or len(kinds) > 32:
            _fail(f"{path}.operation_kinds must be an array of at most 32 strings")
        for kind_index, kind in enumerate(kinds):
            _str(kind, f"{path}.operation_kinds[{kind_index}]", 128)
        _str(row["assessment"], f"{path}.assessment", 2000)
        flags = [_bool(row[name], f"{path}.{name}") for name in
                 ("count_supported", "cap_covers_all_kinds", "count_direction_valid")]
        passing = passing and all(flags) and not _bool(row["sample_scaled"], f"{path}.sample_scaled")
    target = _obj(review["target_compression_check"], "$.target_compression_check",
                  {"extracted_count", "count_supported", "assessment"})
    _count(target["extracted_count"], "$.target_compression_check.extracted_count")
    _str(target["assessment"], "$.target_compression_check.assessment", 2000)
    passing = passing and _bool(target["count_supported"], "$.target_compression_check.count_supported")
    direct = review["direct_component_checks"]
    if not isinstance(direct, list) or [row.get("id") if isinstance(row, dict) else None for row in direct] != [
            row["id"] for row in ledger["direct_gate_components"]]:
        _fail("$.direct_component_checks must list every direct component once, in ledger order")
    for index, row in enumerate(direct):
        path = f"$.direct_component_checks[{index}]"
        _obj(row, path, {"id", "gate_count_supported", "assessment"})
        _str(row["assessment"], f"{path}.assessment", 2000)
        passing = passing and _bool(row["gate_count_supported"], f"{path}.gate_count_supported")
    coverage = _obj(review["coverage"], "$.coverage", {"complete", *COVERAGE_AREAS, "omitted_work"})
    complete = _bool(coverage["complete"], "$.coverage.complete")
    for area in COVERAGE_AREAS:
        if coverage[area] not in COVERAGE_VALUES:
            _fail(f"$.coverage.{area} is invalid")
    omitted = coverage["omitted_work"]
    if not isinstance(omitted, list) or len(omitted) > 32:
        _fail("$.coverage.omitted_work must be an array")
    for index, value in enumerate(omitted):
        _str(value, f"$.coverage.omitted_work[{index}]", 1000)
    passing = passing and complete and not omitted and all(coverage[a] != "not_covered" for a in COVERAGE_AREAS)
    findings = review["findings"]
    if not isinstance(findings, list) or len(findings) > 64:
        _fail("$.findings must be an array of at most 64 findings")
    blocking = 0
    for index, finding in enumerate(findings):
        path = f"$.findings[{index}]"
        _obj(finding, path, {"severity", "kind", "ledger_item", "summary", "evidence"})
        if finding["severity"] not in {"blocking", "non_blocking"} or finding["kind"] not in FINDING_KINDS:
            _fail(f"{path} has an invalid severity or kind")
        item = _str(finding["ledger_item"], f"{path}.ledger_item", 128, nullable=True)
        if item is not None and item not in item_ids and item != "target_compressions":
            _fail(f"{path}.ledger_item names no ledger item")
        _str(finding["summary"], f"{path}.summary", 2000)
        refs = finding["evidence"]
        if not isinstance(refs, list) or not 1 <= len(refs) <= 16:
            _fail(f"{path}.evidence must cite 1..16 references")
        for ref in refs:
            match = _EVIDENCE.fullmatch(ref) if isinstance(ref, str) else None
            if match is None:
                _fail(f"{path}.evidence has an invalid reference")
            first, last, source, ledger_ref, engine_field = match.groups()
            if first and (int(first) > line_count or (last and not int(first) <= int(last) <= line_count)):
                _fail(f"{path}.evidence cites a proof line outside proof.md")
            if source and source not in sources:
                _fail(f"{path}.evidence cites an unknown source file")
            if ledger_ref and ledger_ref not in item_ids and ledger_ref != "target_compressions":
                _fail(f"{path}.evidence cites an unknown ledger item")
            if engine_field and engine_field not in evidence["engine_result"]:
                _fail(f"{path}.evidence cites an unknown engine_result field")
        blocking += finding["severity"] == "blocking"
    _str(review["rationale"], "$.rationale", 4000)
    if review["verdict"] == "reject" and not blocking:
        _fail("a reject verdict requires at least one blocking finding")
    if review["verdict"] == "accept" and (blocking or not passing):
        _fail("an accept verdict requires every check to pass and no blocking finding")
    return deepcopy(review)


def host_cross_check(review: Mapping[str, Any], evidence: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Deterministic host check on a validated review; it never edits the ledger.

    An accept is converted to a reject when the reviewer's own extracted count for a
    category whose basis is not `lower_bound`, or for the target compressions,
    exceeds the ledger count: the ledger then understates work the reviewer found.
    Returns the (possibly converted) review and the IDs that triggered conversion.
    """
    review = deepcopy(dict(review))
    if review["verdict"] != "accept":
        return review, []
    rows = {row["id"]: row for row in evidence["engine_result"]["rows"]}
    understated = []
    for check in review["category_checks"]:
        row = rows[check["id"]]
        extracted = check["extracted_count"]
        if row["count_basis"] != "lower_bound" and extracted is not None and int(extracted) > int(row["count"]):
            understated.append((check["id"], extracted, row["count"]))
    target = review["target_compression_check"]["extracted_count"]
    if target is not None and int(target) > int(rows["target_compressions"]["count"]):
        understated.append(("target_compressions", target, rows["target_compressions"]["count"]))
    if not understated:
        return review, []
    added = [{
        "severity": "blocking", "kind": "count", "ledger_item": item,
        "summary": (f"Host cross-check: the accounting review extracted {extracted}, above the ledger "
                    f"count {count}, so the ledger understates this work."),
        "evidence": [f"ledger:{item}"],
    } for item, extracted, count in understated]
    # Keep the schema bound of 64 findings; an accepted review has only non-blocking ones.
    kept = review["findings"][:max(0, 64 - len(added))]
    review["findings"] = kept + added[:64]
    review["verdict"] = "reject"
    return review, [item for item, _, _ in understated]


def parse_sol_response(body: bytes) -> tuple[Any, dict[str, Any]]:
    """Extract exactly one JSON review from a completed Sol Responses payload."""
    return _parse_responses(body, BEDROCK_SOL_MODELS | {"openai.gpt-5.6-sol", "gpt-5.6-sol"})


def parse_openai_response(body: bytes, model: str) -> tuple[Any, dict[str, Any]]:
    """The same extraction for direct OpenAI, which must return exactly the requested model."""
    return _parse_responses(body, {model})


def _parse_responses(body: bytes, allowed_models: set[str]) -> tuple[Any, dict[str, Any]]:
    payload = _strict_json(body.decode("utf-8"))
    if not isinstance(payload, dict) or payload.get("status") != "completed":
        raise ValueError("response did not complete")
    if payload.get("error") is not None or payload.get("incomplete_details") is not None:
        raise ValueError("response reports an error or incomplete output")
    returned_model = payload.get("model")
    if returned_model not in allowed_models:
        raise ValueError("response model does not match Sol")
    if not isinstance(payload.get("id"), str) or not payload["id"]:
        raise ValueError("response ID is missing")
    output = payload.get("output")
    if not isinstance(output, list):
        raise ValueError("output is not an array")
    texts = []
    for item in output:
        if not isinstance(item, dict):
            raise ValueError("invalid output item")
        if item.get("type") == "reasoning":
            continue
        if item.get("type") != "message" or item.get("role") != "assistant" or item.get("status") != "completed":
            raise ValueError("unexpected tool, role, or incomplete message")
        content = item.get("content")
        if not isinstance(content, list) or len(content) != 1 or not isinstance(content[0], dict) \
                or content[0].get("type") != "output_text" or not isinstance(content[0].get("text"), str):
            raise ValueError("refused or non-text response")
        texts.append(content[0]["text"])
    if len(texts) != 1:
        raise ValueError("expected exactly one JSON review")
    usage = payload.get("usage", {})
    if not isinstance(usage, dict):
        raise ValueError("usage is not an object")
    return _strict_json(texts[0]), {"returned_model": returned_model, "response_id": payload["id"], "usage": usage}


class GateLedgerBedrockClient(BedrockClient):
    """Bedrock Sol client restricted to the accounting-verification stage."""

    def _request_body(self, stage: str, evidence: Mapping[str, Any]) -> bytes:
        if stage != STAGE:
            raise ValueError("gate-ledger client received an unexpected stage")
        return request_body(self.config, evidence)

    def _parse_response(self, response: HttpResponse, stage: str, evidence=None) -> ReviewResult:
        try:
            parsed, meta = parse_sol_response(response.body)
            review = validate_review(parsed, evidence or {})
        except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
            raise JudgeInfraError("Amazon Bedrock returned an invalid gate-ledger review",
                                  diagnostics=[validation_detail(exc)]) from exc
        return ReviewResult(
            review=review,
            provenance={
                "provider": "amazon-bedrock", "api": "responses",
                "output_validation": "prompt-json-schema-and-local",
                "requested_model": self.config.model, **meta,
                "region": self.config.region, "strategy": self.config.strategy,
                "reasoning_effort": self.config.reasoning_effort, "store": False,
            },
            parsed_review=deepcopy(parsed),
        )


@dataclass(frozen=True)
class GateLedgerOpenAIConfig(OpenAIConfig):
    """OpenAIConfig for this stage only: one attempt and the 1800 s read timeout."""
    timeout_seconds: float = TIMEOUT_SECONDS
    max_attempts: int = 1

    def __post_init__(self) -> None:
        if self.timeout_seconds != TIMEOUT_SECONDS or self.max_attempts != 1:
            raise ValueError("gate-ledger accounting uses one attempt and an 1800 s timeout")
        # Every other field passes the paired-lane OpenAIConfig validation unchanged.
        OpenAIConfig(**{**{item.name: getattr(self, item.name) for item in fields(OpenAIConfig)},
                        "timeout_seconds": 300.0})


class GateLedgerOpenAIClient(OpenAIClient):
    """Direct OpenAI Responses client restricted to the accounting-verification stage."""

    def _request_body(self, stage: str, evidence: Mapping[str, Any]) -> bytes:
        if stage != STAGE:
            raise ValueError("gate-ledger client received an unexpected stage")
        return openai_request_body(self.config, evidence)

    def _parse_response(self, response: HttpResponse, stage: str, evidence=None) -> ReviewResult:
        try:
            parsed, meta = parse_openai_response(response.body, self.config.model)
            review = validate_review(parsed, evidence or {})
        except (KeyError, TypeError, ValueError, UnicodeDecodeError, RecursionError) as exc:
            raise JudgeInfraError("OpenAI returned an invalid gate-ledger review",
                                  diagnostics=[validation_detail(exc)]) from exc
        return ReviewResult(
            review=review,
            provenance={
                "provider": "openai", "api": "responses", "endpoint": self.config.endpoint,
                "output_validation": "prompt-json-schema-and-local",
                "requested_model": self.config.model, **meta,
                "strategy": self.config.strategy, "reasoning_effort": self.config.reasoning_effort,
                "store": False,
                "system_prompt_sha256": hashlib.sha256(system_prompt(self.config.strategy).encode()).hexdigest(),
            },
            parsed_review=deepcopy(parsed),
        )


def pinned_openai_config(api_key: str, *, model: str = OPENAI_MODEL) -> GateLedgerOpenAIConfig:
    """The organizer-pinned judge on direct OpenAI: GPT-5.6 Sol, one attempt, 1800 s."""
    if model != OPENAI_MODEL:
        raise ValueError(f"gate-ledger accounting requires HASHSMASH_OPENAI_MODEL={OPENAI_MODEL}")
    return GateLedgerOpenAIConfig(api_key=api_key, model=model, max_tokens=MAX_OUTPUT_TOKENS,
                                  reasoning_effort=REASONING_EFFORT, strategy=STRATEGY)


def client_from_env(environ: Mapping[str, str] | None = None, *, transport=None):
    """Select the accounting client exactly as the paired lanes select their provider."""
    from .provider_adapter import UrllibTransport

    environ = os.environ if environ is None else environ
    provider = environ.get(PROVIDER_ENV, "").strip().lower()
    if provider not in PROVIDERS:
        raise ValueError(f"{PROVIDER_ENV} must be 'bedrock' or 'openai' for gate-ledger accounting")
    credential = environ.get(PROVIDERS[provider]["credential"], "")
    if not credential:
        raise ValueError(f"{PROVIDERS[provider]['credential']} is required for gate-ledger accounting verification")
    transport = transport or UrllibTransport(follow_redirects=False)
    if provider == "bedrock":
        config = pinned_config(credential, region=environ.get(PROVIDERS["bedrock"]["region"]) or REGION)
        return GateLedgerBedrockClient(config, transport=transport)
    config = pinned_openai_config(credential, model=environ.get(PROVIDERS["openai"]["model"], "").strip())
    return GateLedgerOpenAIClient(config, transport=transport)


def pinned_config(api_key: str, *, region: str = REGION) -> BedrockConfig:
    """The organizer-pinned judge: GPT-5.6 Sol on Bedrock, one attempt, 1800 s."""
    return BedrockConfig(api_key=api_key, model=MODEL, region=region, max_tokens=MAX_OUTPUT_TOKENS,
                         timeout_seconds=TIMEOUT_SECONDS, max_attempts=1,
                         reasoning_effort=REASONING_EFFORT, strategy=STRATEGY)


def run_review(evidence: Mapping[str, Any], client: BedrockClient) -> dict[str, Any]:
    result = client.review(STAGE, evidence)
    review, understated = host_cross_check(result.review, evidence)
    validate_review(review, evidence)
    return {
        "schema_version": DOSSIER_VERSION,
        "stage": STAGE,
        "binding": deepcopy(dict(evidence["binding"])),
        "verdict": review["verdict"],
        "review": review,
        "judge_verdict": result.review["verdict"],
        "host_cross_check": {"understated_items": understated},
        "provenance": result.provenance,
    }


def rejection_reason(review: Mapping[str, Any]) -> str:
    """Specific findings, verbatim, for the public rejection reason."""
    blocking = [row for row in review["findings"] if row["severity"] == "blocking"]
    parts = []
    for row in blocking:
        item = f" [{row['ledger_item']}]" if row["ledger_item"] else ""
        parts.append(f"{row['kind']}{item}: {row['summary']} ({', '.join(row['evidence'])})")
    return "Gate-ledger accounting rejected: " + " | ".join(parts)
